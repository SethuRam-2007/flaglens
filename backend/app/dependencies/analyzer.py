"""Build a map of how the sample store fits together.

The map is a graph: dots (nodes) connected by arrows (edges). NetworkX stores
that map. This module adds three kinds of dots and three kinds of arrows.

Dots:
- a feature flag, such as NEW_PAYMENT
- a function, such as charge
- a file, such as payment.py

Arrows:
- flag → function       the function checks that flag
- function → function   the first function calls the second
- function → file       the function is written in that file

It also lists shared variables. A name is shared when two or more functions
use it. payment_token is shared because place_order writes the order field
"payment_token" and charge reads it back with order.get("payment_token").
"""

import ast
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

import networkx as nx

from app.discovery.scanner import (
    DiscoveryBundle,
    ParsedProject,
    discover_flags_with_bundle,
    ensure_strict_ok,
    parse_project,
    validate_parsed_project_root,
)


_ORM_WRITE_METHODS = frozenset(
    {
        "create",
        "update",
        "delete",
        "get_or_create",
        "update_or_create",
        "bulk_create",
        "bulk_update",
    }
)
_ORM_TUPLE_RETURN_WRITES = frozenset({"get_or_create", "update_or_create"})
_ORM_INSTANCE_METHODS = frozenset({"create", "get", "first", "last", "earliest", "latest"})
_ORM_QUERYSET_CHAIN_METHODS = frozenset(
    {
        "filter",
        "exclude",
        "all",
        "select_related",
        "prefetch_related",
        "only",
        "defer",
        "order_by",
        "distinct",
        "select_for_update",
        "using",
        "annotate",
        "none",
    }
)
_ORM_READ_METHODS = _ORM_QUERYSET_CHAIN_METHODS | frozenset(
    {
        "get",
        "first",
        "last",
        "earliest",
        "latest",
        "exists",
        "count",
        "values",
        "values_list",
        "aggregate",
        "in_bulk",
        "contains",
    }
)
_ORM_ALL_MANAGER_METHODS = _ORM_WRITE_METHODS | _ORM_READ_METHODS
_ORM_INSTANCE_CALL_KWARGS = frozenset(
    {"force_insert", "force_update", "using", "update_fields", "keep_parents"}
)
_NON_ORM_RECEIVER_NAMES = frozenset(
    {
        "cache",
        "caches",
        "redis",
        "redis_client",
        "session",
        "client",
        "cursor",
        "conn",
        "storage",
        "fs",
        "path",
        "file",
        "fp",
        "f",
        "img",
        "image",
        "workbook",
        "wb",
        "canvas",
        "fig",
        "plt",
        "form",
        "modelform",
        "response",
        "resp",
        "req",
        "request",
        "settings",
        "os",
        "shutil",
        "logger",
        "log",
        "mock",
    }
)
_DJANGO_MODEL_BASE_NAMES = frozenset(
    {"Model", "AbstractUser", "AbstractBaseUser", "PermissionsMixin"}
)
_DJANGO_CUSTOM_USER_BASES = frozenset({"AbstractUser", "AbstractBaseUser"})
_DJANGO_MANAGER_BASE_NAMES = frozenset({"Manager", "BaseManager", "QuerySet"})
_DJANGO_RELATION_FIELD_TYPES = frozenset(
    {"ForeignKey", "OneToOneField", "ManyToManyField"}
)
_DRF_SERIALIZER_BASES = frozenset(
    {"Serializer", "ModelSerializer", "HyperlinkedModelSerializer", "BaseSerializer"}
)
_KNOWN_FRAMEWORK_ROOT_BASES = (
    frozenset({"object", "Exception", "BaseException"})
    | _DJANGO_MODEL_BASE_NAMES
    | _DJANGO_MANAGER_BASE_NAMES
    | _DRF_SERIALIZER_BASES
)
_ACTIVE_USER_MODEL_SYMBOL = "orm:<AUTH_USER_MODEL>"


@dataclass(frozen=True)
class ManagerMethodEffect:
    """Static ORM behavior summary for a Django Manager method (`self.<op>` / `self.get_queryset()`)."""

    mode: str  # "READ" | "WRITE"
    operation: str
    returns_kind: str | None = None  # "queryset" | "instance" | None


@dataclass(frozen=True)
class ClassMroIndex:
    """Request-scoped Python C3 MRO index with explicit unresolved/dynamic base tracking."""

    mro_by_class: dict[tuple[str, str], tuple[tuple[str, str], ...]]
    unresolved_mro_classes: frozenset[tuple[str, str]] = frozenset()
    has_super_classes: frozenset[tuple[str, str]] = frozenset()
    class_nodes_by_ref: dict[tuple[str, str], ast.ClassDef] = field(default_factory=dict)


@dataclass(frozen=True)
class OrmRelationTarget:
    """Target model/manager identity for a statically resolved Django relation attribute."""

    target_symbol: str
    kind: str  # "instance" | "queryset"
    target_class_ref: tuple[str, str] | None = None
    uncertainty_note: str | None = None


@dataclass(frozen=True)
class OrmExprTarget:
    """Resolution outcome for traversing a Django relation attribute expression."""

    status: str  # "resolved" | "ambiguous"
    orm_symbol: str | None
    kind: str | None  # "instance" | "queryset"
    class_ref: tuple[str, str] | None = None
    consumed_attr_ids: frozenset[int] = frozenset()
    consumed_call_ids: frozenset[int] = frozenset()
    uncertainty_note: str | None = None


@dataclass(frozen=True)
class ScopeBindings:
    """Resolved unambiguous imports and local shadowing for a module or function block."""

    function_aliases: dict[str, tuple[str, str]]
    class_aliases: dict[str, tuple[str, str]]
    module_aliases: dict[str, str]
    external_models: dict[str, str] = field(default_factory=dict)
    django_models_modules: frozenset[str] = field(default_factory=frozenset)
    django_model_bases: frozenset[str] = field(default_factory=frozenset)
    django_manager_bases: frozenset[str] = field(default_factory=frozenset)
    has_django_import: bool = False
    ambiguous_names: frozenset[str] = field(default_factory=frozenset)
    assigned_non_imports: frozenset[str] = field(default_factory=frozenset)
    get_user_model_funcs: frozenset[str] = field(default_factory=frozenset)
    django_auth_modules: frozenset[str] = field(default_factory=frozenset)
    drf_serializer_modules: frozenset[str] = field(default_factory=frozenset)
    drf_serializer_bases: frozenset[str] = field(default_factory=frozenset)
    external_drf_serializers: frozenset[str] = field(default_factory=frozenset)
    has_drf_import: bool = False
    django_relation_fields: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DjangoModelIndex:
    """Indexed project Django models, relations, custom managers, DRF serializers, and user-model state."""

    model_symbols: dict[tuple[str, str], str]
    external_models_by_file: dict[str, dict[str, str]]
    file_django_context: dict[str, bool]
    has_django_context: bool
    drf_serializer_classes: frozenset[tuple[str, str]] = frozenset()
    file_drf_context: dict[str, bool] = field(default_factory=dict)
    active_user_model_symbol: str = _ACTIVE_USER_MODEL_SYMBOL
    active_user_model_certain: bool = False
    relations: dict[tuple[str, str], OrmRelationTarget] = field(default_factory=dict)
    ambiguous_relations: frozenset[tuple[str, str]] = field(default_factory=frozenset)
    manager_classes: frozenset[tuple[str, str]] = frozenset()
    model_managers: dict[tuple[str, str], dict[str, tuple[str, str]]] = field(default_factory=dict)
    model_dynamic_managers: dict[tuple[str, str], frozenset[str]] = field(default_factory=dict)
    manager_models: dict[tuple[str, str], frozenset[tuple[str, str]]] = field(default_factory=dict)
    manager_method_effects: dict[str, ManagerMethodEffect] = field(default_factory=dict)


def _is_abstract_django_model(cls_node):
    for stmt in cls_node.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
            for meta_stmt in stmt.body:
                if (
                    isinstance(meta_stmt, ast.Assign)
                    and len(meta_stmt.targets) == 1
                    and isinstance(meta_stmt.targets[0], ast.Name)
                    and meta_stmt.targets[0].id == "abstract"
                    and isinstance(meta_stmt.value, ast.Constant)
                    and meta_stmt.value.value is True
                ):
                    return True
    return False


def _is_settings_auth_user_model(expr, bindings):
    if not isinstance(expr, ast.Attribute) or expr.attr != "AUTH_USER_MODEL":
        return False
    if not isinstance(expr.value, ast.Name):
        return False
    return (
        bindings.has_django_import
        and expr.value.id == "settings"
        and expr.value.id not in bindings.class_aliases
        and expr.value.id not in bindings.ambiguous_names
        and expr.value.id not in bindings.assigned_non_imports
    )


def _classify_relation_field_call(call_node, bindings):
    func = call_node.func
    if isinstance(func, ast.Name):
        if func.id not in bindings.ambiguous_names and func.id in bindings.django_relation_fields:
            return bindings.django_relation_fields[func.id]
        return None
    if isinstance(func, ast.Attribute) and func.attr in _DJANGO_RELATION_FIELD_TYPES:
        recv_name = _dotted_name(func.value)
        if recv_name and recv_name in bindings.django_models_modules:
            return func.attr
    return None


def _extract_relation_target_arg(call_node):
    for kw in call_node.keywords:
        if kw.arg == "to":
            return kw.value
    if call_node.args:
        return call_node.args[0]
    return None


def _extract_related_name(call_node, rel_type, src_cls_name):
    for kw in call_node.keywords:
        if kw.arg == "related_name":
            val = kw.value
            if isinstance(val, ast.Constant) and val.value is None:
                break
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                rn = val.value
                if not rn or rn == "+" or rn.endswith("+") or "%" in rn or not rn.isidentifier():
                    return None
                return rn
            return None
    if rel_type == "OneToOneField":
        return src_cls_name.lower()
    return f"{src_cls_name.lower()}_set"


def _resolve_relation_target_arg(
    target_node,
    *,
    src_file,
    src_cls_ref,
    bindings,
    classes_by_file,
    concrete_models,
    model_symbols,
    short_name_map,
    app_label_map,
    active_user_symbol,
    active_user_cls_ref,
):
    if target_node is None:
        return None
    if isinstance(target_node, ast.Constant) and isinstance(target_node.value, str):
        raw_ref = target_node.value.strip()
        if raw_ref == "self":
            if src_cls_ref in concrete_models:
                return (model_symbols[src_cls_ref], src_cls_ref)
            return None
        if "." not in raw_ref:
            if not raw_ref.isidentifier():
                return None
            local_ref = (src_file, raw_ref)
            if local_ref in concrete_models:
                return (model_symbols[local_ref], local_ref)
            imported_ref = bindings.class_aliases.get(raw_ref)
            if imported_ref in concrete_models:
                return (model_symbols[imported_ref], imported_ref)
            short_matches = short_name_map.get(raw_ref, ())
            if len(short_matches) == 1:
                only_ref = short_matches[0]
                return (model_symbols[only_ref], only_ref)
            if len(short_matches) > 1:
                return None
            if (
                raw_ref not in bindings.ambiguous_names
                and raw_ref in bindings.external_models
            ):
                return (bindings.external_models[raw_ref], None)
            return None
        if raw_ref.count(".") == 1:
            app_label, model_name = raw_ref.split(".", 1)
            if not (app_label.isidentifier() and model_name.isidentifier()):
                return None
            matches = app_label_map.get((app_label, model_name), ())
            if len(matches) == 1:
                only_ref = matches[0]
                return (model_symbols[only_ref], only_ref)
            if len(matches) > 1:
                return None
            if (app_label, model_name) == ("auth", "User"):
                if active_user_cls_ref is not None:
                    return (active_user_symbol, active_user_cls_ref)
                return ("orm:User", None)
            return None
        return None

    if _is_get_user_model_call(target_node, bindings) or _is_settings_auth_user_model(
        target_node, bindings
    ):
        return (active_user_symbol, active_user_cls_ref)

    cls_ref = _infer_expr_class_ref(target_node, bindings, classes_by_file)
    if cls_ref is not None:
        if cls_ref in concrete_models:
            return (model_symbols[cls_ref], cls_ref)
        return None

    if (
        isinstance(target_node, ast.Name)
        and target_node.id not in bindings.ambiguous_names
        and target_node.id in bindings.external_models
    ):
        return (bindings.external_models[target_node.id], None)

    return None


def _index_django_relations(
    parsed_files,
    module_bindings_by_file,
    classes_by_file,
    custom_user_models,
    model_symbols,
    active_user_symbol,
    active_user_certain,
    class_mro_index: ClassMroIndex | None = None,
):
    class_nodes_by_ref = {}
    duplicate_class_refs = set()
    for file_name, tree in parsed_files:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                cls_ref = (file_name, node.name)
                if cls_ref in class_nodes_by_ref:
                    duplicate_class_refs.add(cls_ref)
                else:
                    class_nodes_by_ref[cls_ref] = node
    for dup_ref in duplicate_class_refs:
        class_nodes_by_ref.pop(dup_ref, None)

    abstract_models = set()
    for cls_ref, cls_node in class_nodes_by_ref.items():
        if _is_abstract_django_model(cls_node):
            abstract_models.add(cls_ref)

    concrete_models = {
        cls_ref for cls_ref in model_symbols if cls_ref not in abstract_models
    }
    short_name_map = {}
    app_label_map = {}
    for cls_ref in sorted(concrete_models):
        mod_file, cls_name = cls_ref
        short_name_map.setdefault(cls_name, []).append(cls_ref)
        file_path = Path(mod_file)
        app_candidates = set(file_path.parts[:-1])
        if file_path.stem:
            app_candidates.add(file_path.stem)
        for app_label in app_candidates:
            app_label_map.setdefault((app_label, cls_name), []).append(cls_ref)

    active_user_cls_ref = (
        next(iter(custom_user_models))
        if active_user_certain and len(custom_user_models) == 1
        else None
    )

    relations = {}
    ambiguous_relations = set()

    def _register_relation(owner_sym, attr_name, target_obj):
        key = (owner_sym, attr_name)
        if key in ambiguous_relations:
            return
        existing = relations.get(key)
        if existing is None:
            relations[key] = target_obj
            return
        if (
            existing.target_symbol != target_obj.target_symbol
            or existing.kind != target_obj.kind
            or existing.target_class_ref != target_obj.target_class_ref
        ):
            relations.pop(key, None)
            ambiguous_relations.add(key)

    for src_cls_ref in sorted(concrete_models):
        src_sym = model_symbols[src_cls_ref]
        # Walk inheritance hierarchy from base -> subclass so child models inherit abstract/base relations
        # while child field overrides win for identical field names.
        mro_chain = (
            class_mro_index.mro_by_class.get(src_cls_ref, (src_cls_ref,))
            if class_mro_index is not None
            else (src_cls_ref,)
        )
        field_stmts = {}
        for owner_ref in reversed(mro_chain):
            owner_file, _owner_cls_name = owner_ref
            owner_bindings = module_bindings_by_file.get(owner_file)
            owner_node = class_nodes_by_ref.get(owner_ref)
            if owner_bindings is None or owner_node is None:
                continue
            for stmt in owner_node.body:
                target_node_name = None
                value_node = None
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                ):
                    target_node_name = stmt.targets[0].id
                    value_node = stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    target_node_name = stmt.target.id
                    value_node = stmt.value
                if target_node_name:
                    field_stmts[target_node_name] = (
                        owner_ref,
                        owner_file,
                        owner_bindings,
                        value_node,
                    )

        for target_node_name, (owner_ref, owner_file, owner_bindings, value_node) in field_stmts.items():
            if not isinstance(value_node, ast.Call):
                continue

            rel_type = _classify_relation_field_call(value_node, owner_bindings)
            if rel_type is None:
                continue

            to_arg = _extract_relation_target_arg(value_node)
            resolved_target = _resolve_relation_target_arg(
                to_arg,
                src_file=owner_file,
                src_cls_ref=src_cls_ref,
                bindings=owner_bindings,
                classes_by_file=classes_by_file,
                concrete_models=concrete_models,
                model_symbols=model_symbols,
                short_name_map=short_name_map,
                app_label_map=app_label_map,
                active_user_symbol=active_user_symbol,
                active_user_cls_ref=active_user_cls_ref,
            )
            if resolved_target is None:
                continue
            target_sym, target_cls_ref = resolved_target

            fwd_kind = "queryset" if rel_type == "ManyToManyField" else "instance"
            _register_relation(
                src_sym,
                target_node_name,
                OrmRelationTarget(
                    target_symbol=target_sym,
                    kind=fwd_kind,
                    target_class_ref=target_cls_ref,
                ),
            )

            reverse_attr = _extract_related_name(value_node, rel_type, src_cls_ref[1])
            if reverse_attr:
                rev_kind = "instance" if rel_type == "OneToOneField" else "queryset"
                _register_relation(
                    target_sym,
                    reverse_attr,
                    OrmRelationTarget(
                        target_symbol=src_sym,
                        kind=rev_kind,
                        target_class_ref=src_cls_ref,
                    ),
                )

    return relations, frozenset(ambiguous_relations)


def _resolve_orm_expr_target(
    expr,
    *,
    bindings,
    classes_by_file,
    orm_index,
    local_orm_instances=None,
    local_querysets=None,
    local_active_user_models=None,
    current_class_ref=None,
    receiver_name=None,
    shadowed=None,
    file_name="<unknown>",
    fn_label="<module>",
):
    """Conservatively resolve a Django relation attribute chain (e.g., `project.versions` or `user.profile`)."""
    if not isinstance(expr, ast.Attribute) or expr.attr == "objects":
        return None
    base = expr.value
    base_sym = None
    base_kind = None
    base_cls_ref = None
    consumed_attrs = set()
    consumed_calls = set()

    if isinstance(base, ast.Name):
        if (
            receiver_name
            and base.id == receiver_name
            and current_class_ref is not None
            and current_class_ref in orm_index.model_symbols
        ):
            base_sym = orm_index.model_symbols[current_class_ref]
            base_kind = "instance"
            base_cls_ref = current_class_ref
        elif local_orm_instances and base.id in local_orm_instances:
            base_sym = local_orm_instances[base.id]
            base_kind = "instance"
    elif isinstance(base, ast.Attribute):
        parent_res = _resolve_orm_expr_target(
            base,
            bindings=bindings,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            local_orm_instances=local_orm_instances,
            local_querysets=local_querysets,
            local_active_user_models=local_active_user_models,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
        )
        if parent_res is None:
            return None
        if parent_res.status == "ambiguous":
            return parent_res
        if parent_res.kind != "instance" or not parent_res.orm_symbol:
            return None
        base_sym = parent_res.orm_symbol
        base_kind = "instance"
        base_cls_ref = parent_res.class_ref
        consumed_attrs.update(parent_res.consumed_attr_ids)
        consumed_calls.update(parent_res.consumed_call_ids)
    elif isinstance(base, ast.Call):
        call_res = classify_orm_call(
            base,
            bindings=bindings,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            local_orm_instances=local_orm_instances,
            local_querysets=local_querysets,
            local_active_user_models=local_active_user_models,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
            in_flag_scope=False,
        )
        if call_res is not None and call_res.kind == "resolved" and call_res.returns_instance_symbol:
            base_sym = call_res.returns_instance_symbol
            base_kind = "instance"
            base_cls_ref = call_res.returns_instance_class
            consumed_calls.add(id(base))
            consumed_calls.update(call_res.consumed_call_ids)
            consumed_attrs.update(call_res.consumed_attr_ids)

    if not base_sym or base_kind != "instance":
        return None

    rel_key = (base_sym, expr.attr)
    if rel_key in orm_index.ambiguous_relations:
        return OrmExprTarget(
            status="ambiguous",
            orm_symbol=None,
            kind=None,
        )
    rel_target = orm_index.relations.get(rel_key)
    if rel_target is None:
        return None
    consumed_attrs.add(id(expr))
    return OrmExprTarget(
        status="resolved",
        orm_symbol=rel_target.target_symbol,
        kind=rel_target.kind,
        class_ref=rel_target.target_class_ref,
        consumed_attr_ids=frozenset(consumed_attrs),
        consumed_call_ids=frozenset(consumed_calls),
        uncertainty_note=rel_target.uncertainty_note,
    )


@dataclass(frozen=True)
class OrmCallClassification:
    """Conservative static classification of a Django ORM manager or instance call."""

    kind: str  # "resolved" | "uncertain"
    orm_symbol: str | None
    mode: str  # "READ" | "WRITE"
    operation: str
    description: str
    consumed_call_ids: frozenset[int] = frozenset()
    consumed_attr_ids: frozenset[int] = frozenset()
    returns_instance_symbol: str | None = None
    returns_instance_class: tuple[str, str] | None = None
    returns_tuple_symbol: str | None = None
    returns_queryset_symbol: str | None = None
    reason: str | None = None
    uncertainty_note: str | None = None


MAX_ORM_RETURN_HOPS = 3


@dataclass(frozen=True)
class OrmReturnSlot:
    """Conservative static ORM return type for one direct return or fixed tuple slot."""

    orm_symbol: str
    kind: str  # "instance" | "queryset"
    class_ref: tuple[str, str] | None = None
    uncertainty_note: str | None = None
    hop_depth: int = 1
    provenance_chain: tuple[str, ...] = ()


@dataclass(frozen=True)
class FunctionOrmReturnSummary:
    """Request-scoped bounded multi-hop ORM return summary for a project function/method."""

    direct: OrmReturnSlot | None = None
    tuple_slots: dict[int, OrmReturnSlot] = field(default_factory=dict)
    hop_depth: int = 1
    provenance_chain: tuple[str, ...] = ()


def _dotted_name(expr):
    """Return dotted string for Name / chained Attribute expressions, else None."""
    parts = []
    cur = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _resolve_module_expr(expr, module_aliases, shadowed=None):
    """Resolve `mod`, `alias`, or `pkg.submod` to a project file if unambiguous and unshadowed."""
    dotted = _dotted_name(expr)
    if not dotted:
        return None
    root = dotted.split(".", 1)[0]
    if shadowed and root in shadowed:
        return None
    return module_aliases.get(dotted)


def _iter_scope_statements(statements):
    """Yield statements within a single lexical scope (do not enter nested defs/classes)."""
    stack = list(reversed(statements or ()))
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield stmt
        nested = []
        for field_name in ("body", "orelse", "finalbody"):
            child_list = getattr(stmt, field_name, None)
            if isinstance(child_list, list):
                nested.extend(child_list)
        handlers = getattr(stmt, "handlers", None)
        if isinstance(handlers, list):
            for handler in handlers:
                if isinstance(getattr(handler, "body", None), list):
                    nested.extend(handler.body)
        cases = getattr(stmt, "cases", None)
        if isinstance(cases, list):
            for case in cases:
                if isinstance(getattr(case, "body", None), list):
                    nested.extend(case.body)
        if nested:
            stack.extend(reversed(nested))


def _record_non_import_targets(stmt, assigned):
    targets = []
    if isinstance(stmt, ast.Assign):
        targets = stmt.targets
    elif isinstance(stmt, ast.AnnAssign):
        targets = [stmt.target]
    elif isinstance(stmt, ast.AugAssign):
        targets = [stmt.target]
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        targets = [stmt.target]
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        targets = [item.optional_vars for item in stmt.items if item.optional_vars is not None]
    for target in targets:
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                assigned.add(sub.id)


def _collect_raw_scope_bindings(
    statements,
    file_name,
    known_files,
    functions_by_file,
    classes_by_file,
    *,
    is_function_scope=False,
):
    fn_cands = {}
    cls_cands = {}
    mod_cands = {}
    ext_model_cands = {}
    models_mods = set()
    model_bases = set()
    manager_bases = set()
    has_django = False
    gum_cands = {}
    auth_mods = set()
    drf_ser_mods = set()
    rel_field_cands = {}
    drf_ser_bases = set()
    ext_drf_ser_cands = set()
    has_drf = False
    assigned_non_imports = set()
    imported_local_names = set()
    unresolved_from_init = []

    for stmt in _iter_scope_statements(statements):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local_name = alias.asname or alias.name
                imported_local_names.add(local_name.split(".", 1)[0])
                if alias.name == "django" or alias.name.startswith("django."):
                    has_django = True
                    if alias.name == "django.db.models":
                        models_mods.add(alias.asname or "django.db.models")
                    if alias.name == "django.contrib.auth":
                        auth_mods.add(alias.asname or "django.contrib.auth")
                elif alias.name == "rest_framework" or alias.name.startswith("rest_framework."):
                    has_drf = True
                    if alias.name == "rest_framework.serializers":
                        drf_ser_mods.add(alias.asname or "rest_framework.serializers")
                module_file = _module_to_file(alias.name, known_files)
                if module_file is not None:
                    mod_cands.setdefault(local_name, set()).add(module_file)
                else:
                    mod_cands.setdefault(local_name, set()).add(None)
        elif isinstance(stmt, ast.ImportFrom):
            full_mod = stmt.module or ""
            if stmt.level == 0 and (full_mod == "django" or full_mod.startswith("django.")):
                has_django = True
                if full_mod == "django.db":
                    for alias in stmt.names:
                        if alias.name == "models":
                            models_mods.add(alias.asname or alias.name)
                elif full_mod == "django.db.models" or full_mod.startswith("django.db.models."):
                    for alias in stmt.names:
                        if alias.name in _DJANGO_MODEL_BASE_NAMES:
                            model_bases.add(alias.asname or alias.name)
                        if alias.name in _DJANGO_MANAGER_BASE_NAMES:
                            manager_bases.add(alias.asname or alias.name)
                elif full_mod == "django.contrib":
                    for alias in stmt.names:
                        if alias.name == "auth":
                            auth_mods.add(alias.asname or alias.name)
                elif full_mod == "django.contrib.auth":
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        local_name = alias.asname or alias.name
                        if alias.name == "get_user_model":
                            gum_cands.setdefault(local_name, set()).add("django.contrib.auth.get_user_model")
                elif full_mod == "django.contrib.auth.models":
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        local_name = alias.asname or alias.name
                        if alias.name in _DJANGO_MODEL_BASE_NAMES:
                            model_bases.add(local_name)
                        if alias.name[:1].isupper():
                            ext_model_cands.setdefault(local_name, set()).add(f"orm:{alias.name}")
            elif stmt.level == 0 and (
                full_mod == "rest_framework" or full_mod.startswith("rest_framework.")
            ):
                has_drf = True
                if full_mod == "rest_framework":
                    for alias in stmt.names:
                        if alias.name == "serializers":
                            drf_ser_mods.add(alias.asname or alias.name)
                elif full_mod == "rest_framework.serializers":
                    for alias in stmt.names:
                        if alias.name in _DRF_SERIALIZER_BASES:
                            drf_ser_bases.add(alias.asname or alias.name)
            elif full_mod == "models" or full_mod.endswith(".models"):
                has_django = True
                module_file_check = _resolve_import_from(
                    file_name, stmt.module, stmt.level, known_files
                )
                if module_file_check is None:
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        local_name = alias.asname or alias.name
                        if alias.name[:1].isupper():
                            ext_model_cands.setdefault(local_name, set()).add(f"orm:{alias.name}")
            elif full_mod == "serializers" or full_mod.endswith(".serializers"):
                has_drf = True
                module_file_check = _resolve_import_from(
                    file_name, stmt.module, stmt.level, known_files
                )
                if module_file_check is None:
                    for alias in stmt.names:
                        if alias.name == "*":
                            continue
                        if alias.name[:1].isupper():
                            ext_drf_ser_cands.add(alias.asname or alias.name)

            module_file = _resolve_import_from(file_name, stmt.module, stmt.level, known_files)
            base_parts = _resolve_base_parts(file_name, stmt.module, stmt.level)
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                imported_local_names.add(local_name)
                if not (full_mod == "django.contrib.auth" and alias.name == "get_user_model"):
                    gum_cands.setdefault(local_name, set()).add(None)
                if (
                    stmt.level == 0
                    and (
                        full_mod == "django.db.models"
                        or full_mod.startswith("django.db.models.")
                    )
                    and alias.name in _DJANGO_RELATION_FIELD_TYPES
                ):
                    rel_field_cands.setdefault(local_name, set()).add(alias.name)
                else:
                    rel_field_cands.setdefault(local_name, set()).add(None)
                matched = False
                if module_file is not None:
                    if alias.name in functions_by_file.get(module_file, set()):
                        fn_cands.setdefault(local_name, set()).add((module_file, alias.name))
                        matched = True
                    if alias.name in classes_by_file.get(module_file, {}):
                        cls_cands.setdefault(local_name, set()).add((module_file, alias.name))
                        matched = True
                if base_parts is not None:
                    sub_file = _parts_to_file([*base_parts, *alias.name.split(".")], known_files)
                    if sub_file is not None:
                        mod_cands.setdefault(local_name, set()).add(sub_file)
                        matched = True
                if not matched and module_file is not None and module_file.endswith("/__init__.py"):
                    unresolved_from_init.append((local_name, module_file, alias.name))
                elif not matched:
                    # Record sentinel None so conflicting re-imports with unknown target stay ambiguous.
                    fn_cands.setdefault(local_name, set()).add(None)
                    cls_cands.setdefault(local_name, set()).add(None)
        elif is_function_scope:
            _record_non_import_targets(stmt, assigned_non_imports)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rel_field_cands.setdefault(stmt.name, set()).add(None)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            _mod_rebinds = set()
            _record_non_import_targets(stmt, _mod_rebinds)
            for _rn in _mod_rebinds:
                rel_field_cands.setdefault(_rn, set()).add(None)

    return {
        "fn_cands": fn_cands,
        "cls_cands": cls_cands,
        "mod_cands": mod_cands,
        "ext_model_cands": ext_model_cands,
        "models_mods": models_mods,
        "model_bases": model_bases,
        "manager_bases": manager_bases,
        "has_django": has_django,
        "gum_cands": gum_cands,
        "auth_mods": auth_mods,
        "drf_ser_mods": drf_ser_mods,
        "drf_ser_bases": drf_ser_bases,
        "ext_drf_ser_cands": ext_drf_ser_cands,
        "has_drf": has_drf,
        "rel_field_cands": rel_field_cands,
        "assigned_non_imports": assigned_non_imports - imported_local_names,
        "unresolved_from_init": unresolved_from_init,
    }


def _finalize_scope_bindings(raw):
    ambiguous = set()
    fn_aliases = {}
    for name, cands in raw["fn_cands"].items():
        real = {c for c in cands if c is not None}
        if len(cands) == 1 and len(real) == 1:
            fn_aliases[name] = next(iter(real))
        elif len(cands) > 1:
            ambiguous.add(name)

    cls_aliases = {}
    for name, cands in raw["cls_cands"].items():
        real = {c for c in cands if c is not None}
        if len(cands) == 1 and len(real) == 1:
            cls_aliases[name] = next(iter(real))
        elif len(cands) > 1:
            ambiguous.add(name)

    mod_aliases = {}
    for name, cands in raw["mod_cands"].items():
        real = {c for c in cands if c is not None}
        if len(cands) == 1 and len(real) == 1:
            mod_aliases[name] = next(iter(real))
        elif len(cands) > 1:
            ambiguous.add(name)

    ext_models = {}
    for name, cands in raw["ext_model_cands"].items():
        if len(cands) == 1 and name not in cls_aliases and name not in ambiguous:
            ext_models[name] = next(iter(cands))

    gum_funcs = set()
    for name, cands in raw["gum_cands"].items():
        real = {c for c in cands if c is not None}
        if len(cands) == 1 and len(real) == 1 and name not in ambiguous:
            gum_funcs.add(name)
        elif len(cands) > 1 and "django.contrib.auth.get_user_model" in real:
            ambiguous.add(name)

    django_rel_fields = {}
    for name, cands in raw.get("rel_field_cands", {}).items():
        real = {c for c in cands if c is not None}
        if (
            len(cands) == 1
            and len(real) == 1
            and name not in ambiguous
            and name not in raw["assigned_non_imports"]
        ):
            django_rel_fields[name] = next(iter(real))

    return ScopeBindings(
        function_aliases=fn_aliases,
        class_aliases=cls_aliases,
        module_aliases=mod_aliases,
        external_models=ext_models,
        django_models_modules=frozenset(raw["models_mods"]),
        django_model_bases=frozenset(raw["model_bases"]),
        django_manager_bases=frozenset(raw.get("manager_bases", ())),
        has_django_import=bool(raw["has_django"]),
        ambiguous_names=frozenset(ambiguous),
        assigned_non_imports=frozenset(raw["assigned_non_imports"]),
        get_user_model_funcs=frozenset(gum_funcs),
        django_auth_modules=frozenset(raw["auth_mods"]),
        drf_serializer_modules=frozenset(raw["drf_ser_mods"]),
        drf_serializer_bases=frozenset(raw["drf_ser_bases"]),
        external_drf_serializers=frozenset(raw["ext_drf_ser_cands"]),
        has_drf_import=bool(raw["has_drf"]),
        django_relation_fields=django_rel_fields,
    )


def _build_module_scope_bindings(parsed_files, known_files, functions_by_file, classes_by_file):
    """Build module-level import bindings for every file, including 1-hop __init__.py re-exports."""
    raw_by_file = {}
    base_by_file = {}
    for file_name, tree in parsed_files:
        raw = _collect_raw_scope_bindings(
            tree.body,
            file_name,
            known_files,
            functions_by_file,
            classes_by_file,
            is_function_scope=False,
        )
        raw_by_file[file_name] = raw
        base_by_file[file_name] = _finalize_scope_bindings(raw)

    # Resolve unambiguous single-hop re-exports through package __init__.py files.
    bindings_by_file = {}
    for file_name, _tree in parsed_files:
        raw = raw_by_file[file_name]
        if raw["unresolved_from_init"]:
            for local_name, init_file, exported_name in raw["unresolved_from_init"]:
                init_b = base_by_file.get(init_file)
                if not init_b or exported_name in init_b.ambiguous_names:
                    continue
                if exported_name in init_b.function_aliases:
                    raw["fn_cands"].setdefault(local_name, set()).add(
                        init_b.function_aliases[exported_name]
                    )
                elif exported_name in init_b.class_aliases:
                    raw["cls_cands"].setdefault(local_name, set()).add(
                        init_b.class_aliases[exported_name]
                    )
                elif exported_name in init_b.module_aliases:
                    raw["mod_cands"].setdefault(local_name, set()).add(
                        init_b.module_aliases[exported_name]
                    )
                elif exported_name in init_b.external_models:
                    raw["ext_model_cands"].setdefault(local_name, set()).add(
                        init_b.external_models[exported_name]
                    )
                elif exported_name in init_b.get_user_model_funcs:
                    raw["gum_cands"].setdefault(local_name, set()).add(
                        "django.contrib.auth.get_user_model"
                    )
                elif exported_name in init_b.external_drf_serializers:
                    raw["ext_drf_ser_cands"].add(local_name)
        finalized = _finalize_scope_bindings(raw)
        fn_aliases = dict(finalized.function_aliases)
        for fn_name in functions_by_file.get(file_name, set()):
            fn_aliases[fn_name] = (file_name, fn_name)
        cls_aliases = dict(finalized.class_aliases)
        for cls_name in classes_by_file.get(file_name, {}):
            cls_aliases[cls_name] = (file_name, cls_name)
        bindings_by_file[file_name] = ScopeBindings(
            function_aliases=fn_aliases,
            class_aliases=cls_aliases,
            module_aliases=finalized.module_aliases,
            external_models=finalized.external_models,
            django_models_modules=finalized.django_models_modules,
            django_model_bases=finalized.django_model_bases,
            django_manager_bases=finalized.django_manager_bases,
            has_django_import=finalized.has_django_import,
            ambiguous_names=finalized.ambiguous_names,
            assigned_non_imports=finalized.assigned_non_imports,
            get_user_model_funcs=finalized.get_user_model_funcs,
            django_auth_modules=finalized.django_auth_modules,
            drf_serializer_modules=finalized.drf_serializer_modules,
            drf_serializer_bases=finalized.drf_serializer_bases,
            external_drf_serializers=finalized.external_drf_serializers,
            has_drf_import=finalized.has_drf_import,
            django_relation_fields=finalized.django_relation_fields,
        )
    return bindings_by_file


def merge_function_scope_bindings(
    base_bindings: ScopeBindings,
    fn_body,
    file_name,
    known_files,
    functions_by_file,
    classes_by_file,
    *,
    shadowed_params=(),
) -> ScopeBindings:
    """Overlay unambiguous function-local imports onto module bindings, respecting shadowing."""
    raw = _collect_raw_scope_bindings(
        fn_body,
        file_name,
        known_files,
        functions_by_file,
        classes_by_file,
        is_function_scope=True,
    )
    local_b = _finalize_scope_bindings(raw)
    blocked = set(shadowed_params) | set(local_b.assigned_non_imports) | set(local_b.ambiguous_names)

    # Function defs/nested assignments shadow module-level get_user_model or module names.
    for sub_stmt in fn_body or ():
        if isinstance(sub_stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            blocked.add(sub_stmt.name)

    if (
        not local_b.function_aliases
        and not local_b.class_aliases
        and not local_b.module_aliases
        and not local_b.external_models
        and not local_b.ambiguous_names
        and not local_b.has_django_import
        and not local_b.get_user_model_funcs
        and not local_b.django_auth_modules
        and not local_b.drf_serializer_modules
        and not local_b.drf_serializer_bases
        and not local_b.external_drf_serializers
        and not local_b.has_drf_import
    ):
        fn_aliases = (
            {k: v for k, v in base_bindings.function_aliases.items() if k not in blocked}
            if not blocked.isdisjoint(base_bindings.function_aliases)
            else base_bindings.function_aliases
        )
        cls_aliases = (
            {k: v for k, v in base_bindings.class_aliases.items() if k not in blocked}
            if not blocked.isdisjoint(base_bindings.class_aliases)
            else base_bindings.class_aliases
        )
        mod_roots_blocked = any(k.split(".", 1)[0] in blocked for k in base_bindings.module_aliases)
        mod_aliases = (
            {
                k: v
                for k, v in base_bindings.module_aliases.items()
                if k.split(".", 1)[0] not in blocked
            }
            if mod_roots_blocked
            else base_bindings.module_aliases
        )
        ext_models = (
            {k: v for k, v in base_bindings.external_models.items() if k not in blocked}
            if not blocked.isdisjoint(base_bindings.external_models)
            else base_bindings.external_models
        )
        gum_funcs = (
            base_bindings.get_user_model_funcs - blocked
            if not blocked.isdisjoint(base_bindings.get_user_model_funcs)
            else base_bindings.get_user_model_funcs
        )
        auth_mods = (
            frozenset(m for m in base_bindings.django_auth_modules if m.split(".", 1)[0] not in blocked)
            if base_bindings.django_auth_modules
            else base_bindings.django_auth_modules
        )
        return ScopeBindings(
            function_aliases=fn_aliases,
            class_aliases=cls_aliases,
            module_aliases=mod_aliases,
            external_models=ext_models,
            django_models_modules=base_bindings.django_models_modules,
            django_model_bases=base_bindings.django_model_bases,
            django_manager_bases=base_bindings.django_manager_bases,
            has_django_import=base_bindings.has_django_import,
            ambiguous_names=base_bindings.ambiguous_names,
            assigned_non_imports=blocked,
            get_user_model_funcs=gum_funcs,
            django_auth_modules=auth_mods,
            drf_serializer_modules=base_bindings.drf_serializer_modules,
            drf_serializer_bases=base_bindings.drf_serializer_bases,
            external_drf_serializers=base_bindings.external_drf_serializers - blocked,
            has_drf_import=base_bindings.has_drf_import,
            django_relation_fields=base_bindings.django_relation_fields,
        )

    fn_aliases = {k: v for k, v in base_bindings.function_aliases.items() if k not in blocked}
    fn_aliases.update(local_b.function_aliases)

    cls_aliases = {k: v for k, v in base_bindings.class_aliases.items() if k not in blocked}
    cls_aliases.update(local_b.class_aliases)

    mod_aliases = {
        k: v
        for k, v in base_bindings.module_aliases.items()
        if k.split(".", 1)[0] not in blocked
    }
    mod_aliases.update(local_b.module_aliases)

    ext_models = {k: v for k, v in base_bindings.external_models.items() if k not in blocked}
    ext_models.update(local_b.external_models)

    gum_funcs = (base_bindings.get_user_model_funcs - blocked) | local_b.get_user_model_funcs
    auth_mods = frozenset(
        m for m in base_bindings.django_auth_modules if m.split(".", 1)[0] not in blocked
    ) | local_b.django_auth_modules
    ext_drf_sers = (base_bindings.external_drf_serializers - blocked) | local_b.external_drf_serializers

    return ScopeBindings(
        function_aliases=fn_aliases,
        class_aliases=cls_aliases,
        module_aliases=mod_aliases,
        external_models=ext_models,
        django_models_modules=base_bindings.django_models_modules | local_b.django_models_modules,
        django_model_bases=base_bindings.django_model_bases | local_b.django_model_bases,
        django_manager_bases=base_bindings.django_manager_bases | local_b.django_manager_bases,
        has_django_import=base_bindings.has_django_import or local_b.has_django_import,
        ambiguous_names=base_bindings.ambiguous_names | local_b.ambiguous_names,
        assigned_non_imports=blocked,
        get_user_model_funcs=gum_funcs,
        django_auth_modules=auth_mods,
        drf_serializer_modules=base_bindings.drf_serializer_modules | local_b.drf_serializer_modules,
        drf_serializer_bases=base_bindings.drf_serializer_bases | local_b.drf_serializer_bases,
        external_drf_serializers=ext_drf_sers,
        has_drf_import=base_bindings.has_drf_import or local_b.has_drf_import,
        django_relation_fields={
            **{k: v for k, v in base_bindings.django_relation_fields.items() if k not in blocked},
            **local_b.django_relation_fields,
        },
    )


def _c3_merge(sequences):
    """Standard Python C3 MRO merge returning linearized list or None if inconsistent."""
    seqs = [list(s) for s in sequences if s]
    result = []
    while seqs:
        candidate = None
        for seq in seqs:
            head = seq[0]
            if all(head not in other[1:] for other in seqs):
                candidate = head
                break
        if candidate is None:
            return None
        result.append(candidate)
        next_seqs = []
        for seq in seqs:
            filtered = [item for item in seq if item != candidate]
            if filtered:
                next_seqs.append(filtered)
        seqs = next_seqs
    return result


def _is_known_framework_root_base(base_expr, bindings):
    dotted = _dotted_name(base_expr)
    if isinstance(base_expr, ast.Name):
        if base_expr.id in _KNOWN_FRAMEWORK_ROOT_BASES:
            return True
        if base_expr.id in bindings.django_model_bases or base_expr.id in bindings.django_manager_bases:
            return True
        if base_expr.id in bindings.drf_serializer_bases:
            return True
        return False
    if dotted and "." in dotted:
        root, attr = dotted.rsplit(".", 1)
        models_mods = set(bindings.django_models_modules)
        if bindings.has_django_import:
            models_mods.add("models")
        ser_mods = set(bindings.drf_serializer_modules)
        if bindings.has_drf_import:
            ser_mods.add("serializers")
        if root in models_mods and attr in (_DJANGO_MODEL_BASE_NAMES | _DJANGO_MANAGER_BASE_NAMES):
            return True
        if root in ser_mods and attr in _DRF_SERIALIZER_BASES:
            return True
    return False


def _compute_class_mro_index(parsed_files, module_bindings_by_file, classes_by_file):
    """Compute conservative Python C3 MROs for all top-level project classes."""
    class_nodes_by_ref = {}
    duplicate_refs = set()
    has_super_classes = set()

    for file_name, tree in parsed_files:
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            ref = (file_name, node.name)
            if ref in class_nodes_by_ref:
                duplicate_refs.add(ref)
            else:
                class_nodes_by_ref[ref] = node
            if any(
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id == "super"
                for sub in ast.walk(node)
            ):
                has_super_classes.add(ref)
    for dup in duplicate_refs:
        class_nodes_by_ref.pop(dup, None)

    direct_bases = {}
    unresolved = set(duplicate_refs)

    for cls_ref, cls_node in class_nodes_by_ref.items():
        file_name = cls_ref[0]
        bindings = module_bindings_by_file[file_name]
        if cls_node.keywords:
            unresolved.add(cls_ref)
        refs = []
        bad_base = False
        for base in cls_node.bases:
            if isinstance(base, ast.Name):
                if base.id in bindings.ambiguous_names:
                    bad_base = True
                    break
                target = bindings.class_aliases.get(base.id)
                if target is not None and target in class_nodes_by_ref:
                    refs.append(target)
                elif _is_known_framework_root_base(base, bindings):
                    continue
                else:
                    bad_base = True
                    break
            elif isinstance(base, ast.Attribute):
                mod_file = _resolve_module_expr(base.value, bindings.module_aliases)
                target = (mod_file, base.attr) if mod_file else None
                if target is not None and target in class_nodes_by_ref:
                    refs.append(target)
                elif _is_known_framework_root_base(base, bindings):
                    continue
                else:
                    bad_base = True
                    break
            elif _is_known_framework_root_base(base, bindings):
                continue
            else:
                bad_base = True
                break
        if bad_base:
            unresolved.add(cls_ref)
            direct_bases[cls_ref] = []
        else:
            direct_bases[cls_ref] = refs

    mro_by_class = {}

    def _compute_one(cls_ref, visiting):
        if cls_ref in mro_by_class:
            return mro_by_class[cls_ref]
        if cls_ref in visiting or cls_ref in unresolved or cls_ref not in class_nodes_by_ref:
            unresolved.add(cls_ref)
            return (cls_ref,)
        bases = direct_bases.get(cls_ref, [])
        if not bases:
            mro_by_class[cls_ref] = (cls_ref,)
            return mro_by_class[cls_ref]
        next_visiting = visiting | {cls_ref}
        parent_mros = []
        for base_ref in bases:
            pm = _compute_one(base_ref, next_visiting)
            if base_ref in unresolved:
                unresolved.add(cls_ref)
                mro_by_class[cls_ref] = (cls_ref,)
                return mro_by_class[cls_ref]
            parent_mros.append(list(pm))
        merged = _c3_merge([*parent_mros, list(bases)])
        if merged is None:
            unresolved.add(cls_ref)
            mro_by_class[cls_ref] = (cls_ref,)
            return mro_by_class[cls_ref]
        mro_by_class[cls_ref] = (cls_ref, *merged)
        return mro_by_class[cls_ref]

    for cls_ref in sorted(class_nodes_by_ref):
        _compute_one(cls_ref, frozenset())

    return ClassMroIndex(
        mro_by_class=mro_by_class,
        unresolved_mro_classes=frozenset(unresolved),
        has_super_classes=frozenset(has_super_classes),
        class_nodes_by_ref=class_nodes_by_ref,
    )


def _resolve_class_method(
    cls_ref: tuple[str, str] | None,
    method_name: str,
    classes_by_file: dict[str, dict[str, Any]],
    class_mro_index: ClassMroIndex | None = None,
) -> tuple[str, str, str] | None:
    """Resolve `cls_ref.method_name` along verified C3 MRO precedence (overrides win cleanly)."""
    if cls_ref is None or not method_name:
        return None
    mro = (
        class_mro_index.mro_by_class.get(cls_ref, (cls_ref,))
        if class_mro_index is not None
        else (cls_ref,)
    )
    for owner_file, owner_cls in mro:
        methods = classes_by_file.get(owner_file, {}).get(owner_cls, {})
        if method_name in methods:
            return (owner_file, owner_cls, method_name)
    return None


def _resolve_model_manager_method(
    func: ast.expr,
    *,
    bindings: ScopeBindings,
    classes_by_file: dict[str, dict[str, Any]],
    orm_index: DjangoModelIndex,
    class_mro_index: ClassMroIndex | None = None,
    shadowed=None,
) -> tuple[tuple[str, str], str, tuple[str, str], str] | None:
    """Resolve `<Model>.<mgr_attr>.<method>` -> (model_cls_ref, mgr_attr, mgr_cls_ref, method_fn_id)."""
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Attribute):
        return None
    mgr_attr = func.value.attr
    model_expr = func.value.value
    shadow_set = set(shadowed or ())
    _orm_sym, model_cls_ref = _resolve_orm_model_expr(
        model_expr, bindings, classes_by_file, orm_index, shadowed=shadow_set
    )
    if model_cls_ref is None:
        return None
    mgr_cls_ref = orm_index.model_managers.get(model_cls_ref, {}).get(mgr_attr)
    if mgr_cls_ref is None:
        return None
    resolved = _resolve_class_method(
        mgr_cls_ref, func.attr, classes_by_file, class_mro_index=class_mro_index
    )
    if resolved is None:
        return None
    owner_file, owner_cls, method_name = resolved
    return (
        model_cls_ref,
        mgr_attr,
        mgr_cls_ref,
        _function_id(owner_file, f"{owner_cls}.{method_name}"),
    )


def _summarize_manager_method_effects(
    *,
    confirmed_managers,
    classes_by_file,
    class_mro_index: ClassMroIndex | None,
    module_bindings_by_file,
    model_symbols,
    confirmed_models,
):
    """Statically summarize ORM operations performed via `self` / `self.get_queryset()` on Manager methods."""
    effects: dict[str, ManagerMethodEffect] = {}
    if not confirmed_managers or class_mro_index is None:
        return effects

    manager_method_nodes = []
    for mgr_ref in sorted(confirmed_managers):
        cls_node = class_mro_index.class_nodes_by_ref.get(mgr_ref)
        if cls_node is None:
            continue
        mgr_file, mgr_cls = mgr_ref
        bindings = module_bindings_by_file.get(mgr_file)
        for item in cls_node.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            mkind = _classify_method_kind(item)
            recv_name, _ = _method_receiver(item, mkind)
            if not recv_name:
                continue
            fn_id = _function_id(mgr_file, f"{mgr_cls}.{item.name}")
            manager_method_nodes.append((fn_id, mgr_ref, item, recv_name, bindings))

    def _unpack_self_chain(call_node: ast.Call, recv_name: str):
        calls = []
        ops = []
        cur = call_node
        while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
            calls.append(cur)
            ops.append(cur.func.attr)
            cur = cur.func.value
        calls.reverse()
        ops.reverse()
        if not ops or not isinstance(cur, ast.Name) or cur.id != recv_name:
            return None
        if ops[0] == "get_queryset":
            ops = ops[1:] or ["all"]
        return ops

    def _unpack_model_qs_return(ret_expr: ast.expr | None, recv_name: str, local_qs_vars: set[str], prior_effs: dict[str, ManagerMethodEffect], mgr_ref: tuple[str, str]):
        if isinstance(ret_expr, ast.Name) and ret_expr.id in local_qs_vars:
            return "queryset"
        if isinstance(ret_expr, ast.Call):
            s_ops = _unpack_self_chain(ret_expr, recv_name)
            if s_ops:
                last = s_ops[-1]
                if last in _ORM_QUERYSET_CHAIN_METHODS or last == "all":
                    return "queryset"
                if last in _ORM_INSTANCE_METHODS:
                    return "instance"
                if len(s_ops) >= 1 and prior_effs:
                    res_m = _resolve_class_method(mgr_ref, s_ops[0], classes_by_file, class_mro_index)
                    if res_m is not None:
                        sub_id = _function_id(res_m[0], f"{res_m[1]}.{res_m[2]}")
                        sub_eff = prior_effs.get(sub_id)
                        if sub_eff is not None and sub_eff.returns_kind == "queryset":
                            if len(s_ops) == 1 or s_ops[-1] in _ORM_QUERYSET_CHAIN_METHODS:
                                return "queryset"
                            if s_ops[-1] in _ORM_INSTANCE_METHODS:
                                return "instance"
            # Direct `<Model>.objects.<qs>()` where Model is a confirmed model in file
            calls = []
            ops = []
            c = ret_expr
            while isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute):
                calls.append(c)
                ops.append(c.func.attr)
                c = c.func.value
            ops.reverse()
            if isinstance(c, ast.Attribute) and c.attr == "objects" and ops:
                last = ops[-1]
                if last in _ORM_QUERYSET_CHAIN_METHODS:
                    return "queryset"
                if last in _ORM_INSTANCE_METHODS:
                    return "instance"
        return None

    for _round in range(3):
        prior = dict(effects)
        changed = False
        for fn_id, mgr_ref, fn_node, recv_name, _bindings in manager_method_nodes:
            writes = []
            reads = []
            local_qs_vars = set()
            ret_kinds = []

            for sub in ast.walk(fn_node):
                if sub is not fn_node and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                    tname = sub.targets[0].id
                    rk = _unpack_model_qs_return(sub.value, recv_name, local_qs_vars, prior, mgr_ref)
                    if rk == "queryset":
                        local_qs_vars.add(tname)
                    else:
                        local_qs_vars.discard(tname)
                if isinstance(sub, ast.Return):
                    rk = _unpack_model_qs_return(sub.value, recv_name, local_qs_vars, prior, mgr_ref)
                    if rk is not None:
                        ret_kinds.append(rk)
                if isinstance(sub, ast.Call):
                    s_ops = _unpack_self_chain(sub, recv_name)
                    if s_ops:
                        if all(op in _ORM_ALL_MANAGER_METHODS for op in s_ops):
                            last = s_ops[-1]
                            is_w = any(op in _ORM_WRITE_METHODS for op in s_ops)
                            if is_w:
                                w_op = last if last in _ORM_WRITE_METHODS else next(op for op in reversed(s_ops) if op in _ORM_WRITE_METHODS)
                                writes.append(w_op)
                            else:
                                reads.append(last)
                        elif s_ops[0] in _ORM_ALL_MANAGER_METHODS or all(op in _ORM_ALL_MANAGER_METHODS for op in s_ops[1:]):
                            # Check delegated `self.helper().delete()` or `self.helper()`
                            res_m = _resolve_class_method(mgr_ref, s_ops[0], classes_by_file, class_mro_index)
                            if res_m is not None:
                                sub_id = _function_id(res_m[0], f"{res_m[1]}.{res_m[2]}")
                                sub_eff = prior.get(sub_id)
                                if sub_eff is not None:
                                    if sub_eff.mode == "WRITE":
                                        writes.append(sub_eff.operation)
                                    elif len(s_ops) > 1 and sub_eff.returns_kind == "queryset" and all(op in _ORM_ALL_MANAGER_METHODS for op in s_ops[1:]):
                                        if any(op in _ORM_WRITE_METHODS for op in s_ops[1:]):
                                            writes.append(s_ops[-1])
                                        else:
                                            reads.append(s_ops[-1])
                                    else:
                                        reads.append(sub_eff.operation)

            if writes or reads:
                mode = "WRITE" if writes else "READ"
                op = writes[0] if writes else reads[0]
                ret_kind = ret_kinds[0] if len(set(ret_kinds)) == 1 else None
                eff = ManagerMethodEffect(mode=mode, operation=op, returns_kind=ret_kind)
                if effects.get(fn_id) != eff:
                    effects[fn_id] = eff
                    changed = True
        if not changed:
            break
    return effects


def _index_django_models(
    parsed_files,
    module_bindings_by_file,
    classes_by_file,
    class_mro_index: ClassMroIndex | None = None,
):
    """Identify Django ORM Models, custom Managers, DRF Serializers, and literal AUTH_USER_MODEL settings."""
    if class_mro_index is None:
        class_mro_index = _compute_class_mro_index(
            parsed_files, module_bindings_by_file, classes_by_file
        )
    class_bases = {}
    confirmed = set()
    confirmed_managers = set()
    custom_user_models = set()
    drf_serializers = set()
    file_django_context = {}
    file_drf_context = {}
    literal_auth_user_models = set()
    auth_user_model_dynamic = False

    for file_name, tree in parsed_files:
        bindings = module_bindings_by_file[file_name]
        models_mods = set(bindings.django_models_modules)
        if bindings.has_django_import:
            models_mods.add("models")
        ser_mods = set(bindings.drf_serializer_modules)
        if bindings.has_drf_import:
            ser_mods.add("serializers")
        file_has_django = bindings.has_django_import or bool(bindings.external_models)
        file_drf_context[file_name] = bindings.has_drf_import

        # Detect literal vs dynamic AUTH_USER_MODEL settings at module scope.
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and t.id == "AUTH_USER_MODEL":
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            literal_auth_user_models.add(stmt.value.value)
                        else:
                            auth_user_model_dynamic = True
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id == "AUTH_USER_MODEL"
                and stmt.value is not None
            ):
                if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    literal_auth_user_models.add(stmt.value.value)
                else:
                    auth_user_model_dynamic = True

        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            ref = (file_name, node.name)
            class_bases[ref] = list(node.bases)
            for base in node.bases:
                dotted = _dotted_name(base)
                if isinstance(base, ast.Name) and base.id in bindings.django_model_bases:
                    confirmed.add(ref)
                    file_has_django = True
                    if base.id in _DJANGO_CUSTOM_USER_BASES:
                        custom_user_models.add(ref)
                    break
                if dotted and "." in dotted:
                    root, attr = dotted.rsplit(".", 1)
                    if root in models_mods and attr in _DJANGO_MODEL_BASE_NAMES:
                        confirmed.add(ref)
                        file_has_django = True
                        if attr in _DJANGO_CUSTOM_USER_BASES:
                            custom_user_models.add(ref)
                        break

                if isinstance(base, ast.Name) and base.id in bindings.django_manager_bases:
                    confirmed_managers.add(ref)
                    file_has_django = True
                    break
                if dotted and "." in dotted:
                    root, attr = dotted.rsplit(".", 1)
                    if root in models_mods and attr in _DJANGO_MANAGER_BASE_NAMES:
                        confirmed_managers.add(ref)
                        file_has_django = True
                        break

                if isinstance(base, ast.Name) and base.id in bindings.drf_serializer_bases:
                    drf_serializers.add(ref)
                    file_drf_context[file_name] = True
                    break
                if dotted and "." in dotted:
                    root, attr = dotted.rsplit(".", 1)
                    if root in ser_mods and attr in _DRF_SERIALIZER_BASES:
                        drf_serializers.add(ref)
                        file_drf_context[file_name] = True
                        break

        if not file_has_django:
            for sub in ast.walk(tree):
                if (
                    isinstance(sub, ast.Attribute)
                    and sub.attr == "objects"
                    and isinstance(sub.value, (ast.Name, ast.Attribute))
                ):
                    file_has_django = True
                    break
        file_django_context[file_name] = file_has_django

    # Propagate project-local subclasses of confirmed Django Models, Managers, and DRF Serializers.
    changed = True
    while changed:
        changed = False
        for (file_name, cls_name), bases in class_bases.items():
            ref = (file_name, cls_name)
            bindings = module_bindings_by_file[file_name]
            for base in bases:
                target = None
                if isinstance(base, ast.Name):
                    target = bindings.class_aliases.get(base.id)
                else:
                    mod_file = (
                        _resolve_module_expr(base.value, bindings.module_aliases)
                        if isinstance(base, ast.Attribute)
                        else None
                    )
                    if mod_file and base.attr in classes_by_file.get(mod_file, {}):
                        target = (mod_file, base.attr)
                if ref not in confirmed and target in confirmed:
                    confirmed.add(ref)
                    if target in custom_user_models:
                        custom_user_models.add(ref)
                    file_django_context[file_name] = True
                    changed = True
                    break
                if ref not in confirmed_managers and target in confirmed_managers:
                    confirmed_managers.add(ref)
                    file_django_context[file_name] = True
                    changed = True
                    break
                if ref not in drf_serializers and target in drf_serializers:
                    drf_serializers.add(ref)
                    file_drf_context[file_name] = True
                    changed = True
                    break

    name_counts = {}
    for _file_name, cls_name in confirmed:
        name_counts[cls_name] = name_counts.get(cls_name, 0) + 1

    model_symbols = {
        (file_name, cls_name): (
            f"orm:{cls_name}"
            if name_counts.get(cls_name, 0) == 1
            else f"orm:{file_name}:{cls_name}"
        )
        for file_name, cls_name in confirmed
    }

    # Index custom manager assignments on models (`objects = CustomManager()` / `active = QuerySet.as_manager()`),
    # inheriting manager bindings along MRO while letting model overrides win.
    direct_model_managers: dict[tuple[str, str], dict[str, tuple[str, str]]] = {}
    direct_dynamic_managers: dict[tuple[str, str], set[str]] = {}
    for cls_ref in sorted(confirmed):
        cls_node = class_mro_index.class_nodes_by_ref.get(cls_ref)
        if cls_node is None:
            continue
        cls_file = cls_ref[0]
        bindings = module_bindings_by_file[cls_file]
        for stmt in cls_node.body:
            tname = None
            val = None
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                tname = stmt.targets[0].id
                val = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                tname = stmt.target.id
                val = stmt.value
            if not tname or not isinstance(val, ast.Call):
                continue
            # Check explicit `CustomManager()` or `CustomQuerySet.as_manager()`
            mgr_cls_ref = None
            if (
                isinstance(val.func, ast.Attribute)
                and val.func.attr == "as_manager"
            ):
                cand = _infer_expr_class_ref(val.func.value, bindings, classes_by_file)
                if cand in confirmed_managers:
                    mgr_cls_ref = cand
            else:
                cand = _infer_expr_class_ref(val.func, bindings, classes_by_file)
                if cand in confirmed_managers:
                    mgr_cls_ref = cand
            if mgr_cls_ref is not None:
                direct_model_managers.setdefault(cls_ref, {})[tname] = mgr_cls_ref
            elif tname == "objects" and not _is_known_default_manager_call(val, bindings):
                direct_dynamic_managers.setdefault(cls_ref, set()).add(tname)

    model_managers: dict[tuple[str, str], dict[str, tuple[str, str]]] = {}
    model_dynamic_managers: dict[tuple[str, str], frozenset[str]] = {}
    manager_models_mut: dict[tuple[str, str], set[tuple[str, str]]] = {}
    concrete_models_set = {
        cls_ref
        for cls_ref in confirmed
        if not (
            cls_ref in class_mro_index.class_nodes_by_ref
            and _is_abstract_django_model(class_mro_index.class_nodes_by_ref[cls_ref])
        )
    }

    for cls_ref in sorted(confirmed):
        mro_chain = class_mro_index.mro_by_class.get(cls_ref, (cls_ref,))
        resolved_mgrs: dict[str, tuple[str, str]] = {}
        dyn_mgrs: set[str] = set()
        for owner_ref in reversed(mro_chain):
            for attr_name, m_ref in direct_model_managers.get(owner_ref, {}).items():
                resolved_mgrs[attr_name] = m_ref
                dyn_mgrs.discard(attr_name)
            for attr_name in direct_dynamic_managers.get(owner_ref, ()):
                resolved_mgrs.pop(attr_name, None)
                dyn_mgrs.add(attr_name)
        if resolved_mgrs:
            model_managers[cls_ref] = resolved_mgrs
            if cls_ref in concrete_models_set:
                for m_ref in resolved_mgrs.values():
                    for anc_ref in class_mro_index.mro_by_class.get(m_ref, (m_ref,)):
                        if anc_ref in confirmed_managers:
                            manager_models_mut.setdefault(anc_ref, set()).add(cls_ref)
        if dyn_mgrs:
            model_dynamic_managers[cls_ref] = frozenset(dyn_mgrs)

    manager_models = {k: frozenset(v) for k, v in manager_models_mut.items()}
    manager_method_effects = _summarize_manager_method_effects(
        confirmed_managers=confirmed_managers,
        classes_by_file=classes_by_file,
        class_mro_index=class_mro_index,
        module_bindings_by_file=module_bindings_by_file,
        model_symbols=model_symbols,
        confirmed_models=confirmed,
    )

    # Conservative AUTH_USER_MODEL resolution: never assume auth.User unless statically confirmed.
    active_user_symbol = _ACTIVE_USER_MODEL_SYMBOL
    active_user_certain = False
    if not auth_user_model_dynamic and len(literal_auth_user_models) == 1:
        setting_val = next(iter(literal_auth_user_models))
        if "." in setting_val:
            app_label, model_name = setting_val.rsplit(".", 1)
            if setting_val == "auth.User" and not custom_user_models:
                active_user_symbol = "orm:User"
                active_user_certain = True
            else:
                matches = [
                    ref
                    for ref in confirmed
                    if ref[1] == model_name and (app_label in ref[0].split("/"))
                ]
                if len(matches) == 1:
                    active_user_symbol = model_symbols[matches[0]]
                    active_user_certain = True

    ext_models_by_file = {
        file_name: dict(module_bindings_by_file[file_name].external_models)
        for file_name, _tree in parsed_files
    }
    relations, ambiguous_relations = _index_django_relations(
        parsed_files=parsed_files,
        module_bindings_by_file=module_bindings_by_file,
        classes_by_file=classes_by_file,
        custom_user_models=custom_user_models,
        model_symbols=model_symbols,
        active_user_symbol=active_user_symbol,
        active_user_certain=active_user_certain,
        class_mro_index=class_mro_index,
    )
    return DjangoModelIndex(
        model_symbols=model_symbols,
        external_models_by_file=ext_models_by_file,
        file_django_context=file_django_context,
        has_django_context=any(file_django_context.values()),
        drf_serializer_classes=frozenset(drf_serializers),
        file_drf_context=file_drf_context,
        active_user_model_symbol=active_user_symbol,
        active_user_model_certain=active_user_certain,
        relations=relations,
        ambiguous_relations=ambiguous_relations,
        manager_classes=frozenset(confirmed_managers),
        model_managers=model_managers,
        model_dynamic_managers=model_dynamic_managers,
        manager_models=manager_models,
        manager_method_effects=manager_method_effects,
    )


def _is_known_default_manager_call(call_node: ast.Call, bindings: ScopeBindings) -> bool:
    dotted = _dotted_name(call_node.func)
    if isinstance(call_node.func, ast.Name):
        return call_node.func.id in bindings.django_manager_bases
    if dotted and "." in dotted:
        root, attr = dotted.rsplit(".", 1)
        models_mods = set(bindings.django_models_modules)
        if bindings.has_django_import:
            models_mods.add("models")
        return root in models_mods and attr in _DJANGO_MANAGER_BASE_NAMES
    return False


def _is_get_user_model_call(expr, bindings, shadowed=None):
    """Return True only when expr is an unambiguous, unshadowed django.contrib.auth.get_user_model() call."""
    if not isinstance(expr, ast.Call):
        return False
    shadow_set = set(shadowed or ())
    func = expr.func
    if isinstance(func, ast.Name):
        return (
            func.id in bindings.get_user_model_funcs
            and func.id not in shadow_set
            and func.id not in bindings.ambiguous_names
        )
    dotted = _dotted_name(func)
    if dotted and dotted.endswith(".get_user_model"):
        mod_prefix = dotted[: -len(".get_user_model")]
        root = mod_prefix.split(".", 1)[0]
        if root in shadow_set or root in bindings.ambiguous_names:
            return False
        return mod_prefix in bindings.django_auth_modules
    return False


def _resolve_drf_serializer_annotation(ann, bindings, orm_index, shadowed=None):
    """Return True when an annotation refers to a statically known DRF serializer class."""
    if ann is None:
        return False
    shadow_set = set(shadowed or ())
    if isinstance(ann, ast.Name):
        if ann.id in shadow_set or ann.id in bindings.ambiguous_names:
            return False
        cls_ref = bindings.class_aliases.get(ann.id)
        return (
            cls_ref in orm_index.drf_serializer_classes
            or ann.id in bindings.external_drf_serializers
        )
    if isinstance(ann, ast.Attribute):
        mod_file = _resolve_module_expr(ann.value, bindings.module_aliases, shadowed=shadow_set)
        return bool(mod_file and (mod_file, ann.attr) in orm_index.drf_serializer_classes)
    return False


def _is_verified_drf_ctor_or_getter(
    expr, bindings, orm_index, file_name, receiver_name=None, shadowed=None
):
    """Return True when expr invokes a verified DRF Serializer class or ViewSet.get_serializer()."""
    if not isinstance(expr, ast.Call):
        return False
    shadow_set = set(shadowed or ())
    recv_names = {"self", "cls"}
    if receiver_name:
        recv_names.add(receiver_name)
    func = expr.func
    if isinstance(func, ast.Name):
        if func.id in shadow_set or func.id in bindings.ambiguous_names:
            return False
        cls_ref = bindings.class_aliases.get(func.id)
        if cls_ref in orm_index.drf_serializer_classes:
            return True
        if func.id in bindings.external_drf_serializers:
            return True
        return False
    if isinstance(func, ast.Attribute):
        if func.attr == "get_serializer" and orm_index.file_drf_context.get(file_name, False):
            if isinstance(func.value, ast.Name) and func.value.id in recv_names:
                return True
        mod_file = _resolve_module_expr(func.value, bindings.module_aliases, shadowed=shadow_set)
        if mod_file and (mod_file, func.attr) in orm_index.drf_serializer_classes:
            return True
    return False


def _collect_fn_drf_serializer_vars(
    fn_node,
    *,
    bindings,
    orm_index,
    file_name,
    receiver_name=None,
    shadowed=None,
):
    """Identify parameters and local variables with statically verified DRF serializer identity."""
    if fn_node is None:
        return set()
    file_has_drf = orm_index.file_drf_context.get(file_name, False)
    ser_vars = set()
    shadow_set = set(shadowed or ())

    # 1. Parameter annotations or standard DRF ViewSet perform_create/perform_update hook parameter.
    if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = list(fn_node.args.posonlyargs) + list(fn_node.args.args) + list(fn_node.args.kwonlyargs)
        for arg in args:
            if _resolve_drf_serializer_annotation(
                arg.annotation, bindings, orm_index, shadowed=shadow_set
            ):
                ser_vars.add(arg.arg)
        if file_has_drf and fn_node.name in {"perform_create", "perform_update"} and receiver_name:
            non_recv = [a.arg for a in fn_node.args.posonlyargs + fn_node.args.args if a.arg != receiver_name]
            if non_recv:
                ser_vars.add(non_recv[0])

    # 2. Local assignments / DRF protocol (`.is_valid(...)` or `.validated_data`) inside a verified DRF file.
    stmts = fn_node.body if isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn_node
    for stmt in _iter_scope_statements(stmts):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            tname = stmt.targets[0].id
            if _is_verified_drf_ctor_or_getter(
                stmt.value,
                bindings,
                orm_index,
                file_name,
                receiver_name=receiver_name,
                shadowed=shadow_set,
            ):
                ser_vars.add(tname)
            else:
                ser_vars.discard(tname)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            tname = stmt.target.id
            ann_is_ser = _resolve_drf_serializer_annotation(
                stmt.annotation, bindings, orm_index, shadowed=shadow_set
            )
            if ann_is_ser or (
                stmt.value is not None
                and _is_verified_drf_ctor_or_getter(
                    stmt.value,
                    bindings,
                    orm_index,
                    file_name,
                    receiver_name=receiver_name,
                    shadowed=shadow_set,
                )
            ):
                ser_vars.add(tname)
            elif stmt.value is not None:
                ser_vars.discard(tname)
        if file_has_drf:
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "is_valid"
                    and isinstance(sub.func.value, ast.Name)
                ):
                    ser_vars.add(sub.func.value.id)
                elif (
                    isinstance(sub, ast.Attribute)
                    and sub.attr == "validated_data"
                    and isinstance(sub.value, ast.Name)
                ):
                    ser_vars.add(sub.value.id)
    return ser_vars


def _canonical_orm_symbol_for_class(owner_file, cls_name, orm_index):
    existing = orm_index.model_symbols.get((owner_file, cls_name))
    if existing is not None:
        return existing
    return f"orm:{cls_name}"


def _resolve_orm_model_expr(expr, bindings, classes_by_file, orm_index, shadowed=None):
    """Resolve `<Model>` or `pkg.models.<Model>` statically to (orm_symbol, class_ref_or_None)."""
    if isinstance(expr, ast.Name):
        name = expr.id
        if shadowed and name in shadowed:
            return None, None
        if name in bindings.ambiguous_names:
            return None, None
        cls_ref = bindings.class_aliases.get(name)
        if cls_ref is not None:
            return _canonical_orm_symbol_for_class(cls_ref[0], cls_ref[1], orm_index), cls_ref
        ext_sym = bindings.external_models.get(name)
        if ext_sym is not None:
            return ext_sym, None
        return None, None
    if isinstance(expr, ast.Attribute):
        mod_file = _resolve_module_expr(expr.value, bindings.module_aliases, shadowed=shadowed)
        if mod_file and expr.attr in classes_by_file.get(mod_file, {}):
            cls_ref = (mod_file, expr.attr)
            return _canonical_orm_symbol_for_class(mod_file, expr.attr, orm_index), cls_ref
    return None, None


def classify_orm_call(
    call_node,
    *,
    bindings,
    classes_by_file,
    orm_index,
    local_orm_instances=None,
    local_querysets=None,
    local_active_user_models=None,
    local_drf_serializers=None,
    local_instance_types=None,
    current_class_ref=None,
    receiver_name=None,
    shadowed=None,
    file_name="",
    fn_label="",
    in_flag_scope=False,
    orm_return_summaries=None,
    functions_by_file=None,
    class_mro_index: ClassMroIndex | None = None,
):
    """Conservatively classify Django ORM manager chains and model instance save/delete calls."""
    local_orm_instances = local_orm_instances or {}
    local_querysets = local_querysets or {}
    local_active_user_models = set(local_active_user_models or ())
    local_drf_serializers = set(local_drf_serializers or ())
    local_instance_types = local_instance_types or {}
    shadowed_set = set(shadowed or ())
    orm_return_summaries = orm_return_summaries or {}
    functions_by_file = functions_by_file or {}

    # Walk chained call expressions (e.g., Model.objects.filter(...).exclude(...).delete()).
    chain_calls = []
    chain_ops = []
    cur = call_node
    while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
        chain_calls.append(cur)
        chain_ops.append(cur.func.attr)
        cur = cur.func.value
    chain_calls.reverse()
    chain_ops.reverse()

    if not chain_ops:
        return None

    last_op = chain_ops[-1]

    # Case 1: Explicit Django `<Model>.<mgr_attr>.<ops>(...)` manager / queryset chain
    # Covers built-in `objects`, custom manager attributes (`Model.active_objects`),
    # custom manager methods (`Model.objects.custom()`), and dynamic manager uncertainty.
    if isinstance(cur, ast.Attribute):
        mgr_attr = cur.attr
        model_expr = cur.value
        uncertainty_note = None
        via_get_user_model = False
        if isinstance(model_expr, ast.Name) and model_expr.id in local_active_user_models:
            orm_symbol = orm_index.active_user_model_symbol
            cls_ref = None
            via_get_user_model = True
        elif _is_get_user_model_call(model_expr, bindings, shadowed=shadowed_set):
            orm_symbol = orm_index.active_user_model_symbol
            cls_ref = None
            via_get_user_model = True
        else:
            orm_symbol, cls_ref = _resolve_orm_model_expr(
                model_expr, bindings, classes_by_file, orm_index, shadowed=shadowed_set
            )
            if (
                orm_symbol is None
                and isinstance(model_expr, ast.Name)
                and receiver_name
                and model_expr.id == receiver_name
                and current_class_ref is not None
            ):
                cls_ref = current_class_ref
                orm_symbol = _canonical_orm_symbol_for_class(
                    current_class_ref[0], current_class_ref[1], orm_index
                )
            if orm_symbol is None and mgr_attr == "objects":
                # Conservative fallback for unimported/self-contained ORM snippets with PascalCase Model.objects.<op>()
                if (
                    isinstance(model_expr, ast.Name)
                    and model_expr.id not in shadowed_set
                    and model_expr.id not in bindings.ambiguous_names
                    and model_expr.id[:1].isupper()
                    and model_expr.id not in {"self", "cls"}
                ):
                    orm_symbol = f"orm:{model_expr.id}"

        model_mgrs = orm_index.model_managers.get(cls_ref, {}) if cls_ref is not None else {}
        dyn_mgrs = orm_index.model_dynamic_managers.get(cls_ref, ()) if cls_ref is not None else ()
        is_manager_attr = (
            mgr_attr == "objects"
            or mgr_attr in model_mgrs
            or mgr_attr in dyn_mgrs
        )
        if is_manager_attr:
            first_op = chain_ops[0]
            mgr_cls_ref = model_mgrs.get(mgr_attr)
            if first_op not in _ORM_ALL_MANAGER_METHODS and mgr_cls_ref is not None and orm_symbol is not None:
                resolved_mgr_m = _resolve_class_method(
                    mgr_cls_ref, first_op, classes_by_file, class_mro_index=class_mro_index
                )
                if resolved_mgr_m is not None:
                    mgr_fn_id = _function_id(resolved_mgr_m[0], f"{resolved_mgr_m[1]}.{resolved_mgr_m[2]}")
                    eff = orm_index.manager_method_effects.get(mgr_fn_id)
                    trailing_ops = chain_ops[1:]
                    if eff is not None and (
                        not trailing_ops
                        or (
                            eff.returns_kind == "queryset"
                            and all(op in _ORM_ALL_MANAGER_METHODS for op in trailing_ops)
                        )
                    ):
                        is_write = eff.mode == "WRITE" or any(op in _ORM_WRITE_METHODS for op in trailing_ops)
                        mode = "WRITE" if is_write else "READ"
                        op_name = (
                            last_op
                            if last_op in _ORM_WRITE_METHODS
                            else next((op for op in reversed(trailing_ops) if op in _ORM_WRITE_METHODS), None)
                            or (eff.operation if eff.mode == "WRITE" else last_op)
                        )
                        ret_inst_sym = (
                            orm_symbol
                            if (
                                (not trailing_ops and eff.returns_kind == "instance")
                                or (trailing_ops and last_op in _ORM_INSTANCE_METHODS)
                            )
                            else None
                        )
                        ret_inst_cls = cls_ref if ret_inst_sym is not None else None
                        ret_tuple_sym = (
                            orm_symbol if (trailing_ops and last_op in _ORM_TUPLE_RETURN_WRITES) else None
                        )
                        ret_qs_sym = (
                            orm_symbol
                            if (
                                not is_write
                                and (
                                    (not trailing_ops and eff.returns_kind == "queryset")
                                    or (trailing_ops and last_op in _ORM_QUERYSET_CHAIN_METHODS)
                                )
                            )
                            else None
                        )
                        desc_prefix = _dotted_name(model_expr) or "<dynamic>"
                        return OrmCallClassification(
                            kind="resolved",
                            orm_symbol=orm_symbol,
                            mode=mode,
                            operation=op_name,
                            description=f"{desc_prefix}.{mgr_attr}.{'.'.join(chain_ops)}()",
                            consumed_call_ids=frozenset(id(c) for c in chain_calls[:-1]),
                            consumed_attr_ids=frozenset({id(cur)}),
                            returns_instance_symbol=ret_inst_sym,
                            returns_instance_class=ret_inst_cls,
                            returns_tuple_symbol=ret_tuple_sym,
                            returns_queryset_symbol=ret_qs_sym,
                            uncertainty_note=uncertainty_note,
                        )
                    return None
            if mgr_attr in dyn_mgrs and first_op not in _ORM_ALL_MANAGER_METHODS:
                desc_prefix = _dotted_name(model_expr) or "<dynamic>"
                return OrmCallClassification(
                    kind="uncertain",
                    orm_symbol=None,
                    mode="READ",
                    operation=first_op,
                    description=f"{desc_prefix}.{mgr_attr}.{'.'.join(chain_ops)}()",
                    consumed_call_ids=frozenset(id(c) for c in chain_calls[:-1]),
                    consumed_attr_ids=frozenset({id(cur)}),
                    reason=(
                        f"{file_name}:{fn_label}:{call_node.lineno}: Custom manager method "
                        f"'.{first_op}()' on dynamic manager '{desc_prefix}.{mgr_attr}' cannot be mapped statically."
                    ),
                )
            if last_op in _ORM_ALL_MANAGER_METHODS:
                consumed_calls = frozenset(id(c) for c in chain_calls[:-1])
                consumed_attrs = frozenset({id(cur)})
                if via_get_user_model and isinstance(model_expr, ast.Call):
                    desc_prefix = f"{_dotted_name(model_expr.func) or 'get_user_model'}()"
                else:
                    desc_prefix = _dotted_name(model_expr) or "<dynamic>"
                desc = f"{desc_prefix}.{mgr_attr}.{'.'.join(chain_ops)}()"

                if via_get_user_model and not orm_index.active_user_model_certain:
                    uncertainty_note = (
                        f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{mgr_attr}.{last_op}() via "
                        f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                        f"identity cannot be established statically."
                    )

                if orm_symbol is None:
                    model_desc = _dotted_name(model_expr) or "<dynamic>"
                    reason = (
                        f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{mgr_attr}.{last_op}() on "
                        f"'{model_desc}' has uncertain model identity and cannot be mapped statically."
                    )
                    return OrmCallClassification(
                        kind="uncertain",
                        orm_symbol=None,
                        mode="WRITE" if last_op in _ORM_WRITE_METHODS else "READ",
                        operation=last_op,
                        description=desc,
                        consumed_call_ids=consumed_calls,
                        consumed_attr_ids=consumed_attrs,
                        reason=reason,
                    )

                is_write = any(op in _ORM_WRITE_METHODS for op in chain_ops)
                mode = "WRITE" if is_write else "READ"
                op_name = (
                    last_op
                    if last_op in _ORM_WRITE_METHODS
                    else next((op for op in reversed(chain_ops) if op in _ORM_WRITE_METHODS), last_op)
                )
                ret_inst_sym = orm_symbol if last_op in _ORM_INSTANCE_METHODS else None
                ret_inst_cls = cls_ref if last_op in _ORM_INSTANCE_METHODS else None
                ret_tuple_sym = orm_symbol if last_op in _ORM_TUPLE_RETURN_WRITES else None
                ret_qs_sym = (
                    orm_symbol if (not is_write and last_op in _ORM_QUERYSET_CHAIN_METHODS) else None
                )
                return OrmCallClassification(
                    kind="resolved",
                    orm_symbol=orm_symbol,
                    mode=mode,
                    operation=op_name,
                    description=desc,
                    consumed_call_ids=consumed_calls,
                    consumed_attr_ids=consumed_attrs,
                    returns_instance_symbol=ret_inst_sym,
                    returns_instance_class=ret_inst_cls,
                    returns_tuple_symbol=ret_tuple_sym,
                    returns_queryset_symbol=ret_qs_sym,
                    uncertainty_note=uncertainty_note,
                )

    # Case 1-mgr: Inside a statically bound single-model Django Manager (`self.filter(...)` / `self.get_queryset().filter(...)`)
    if (
        current_class_ref is not None
        and current_class_ref in orm_index.manager_classes
        and isinstance(cur, ast.Name)
        and receiver_name
        and cur.id == receiver_name
    ):
        mgr_ops = chain_ops[1:] if chain_ops[0] == "get_queryset" else chain_ops
        mgr_calls = chain_calls[1:] if chain_ops[0] == "get_queryset" else chain_calls
        mgr_ops_valid = bool(mgr_ops) and all(op in _ORM_ALL_MANAGER_METHODS for op in mgr_ops)
        bound_models = orm_index.manager_models.get(current_class_ref, frozenset())
        if mgr_ops_valid and len(bound_models) == 1:
            only_model_ref = next(iter(bound_models))
            orm_symbol = _canonical_orm_symbol_for_class(
                only_model_ref[0], only_model_ref[1], orm_index
            )
            last_mgr_op = mgr_ops[-1]
            is_write = any(op in _ORM_WRITE_METHODS for op in mgr_ops)
            mode = "WRITE" if is_write else "READ"
            op_name = (
                last_mgr_op
                if last_mgr_op in _ORM_WRITE_METHODS
                else next((op for op in reversed(mgr_ops) if op in _ORM_WRITE_METHODS), last_mgr_op)
            )
            ret_inst_sym = orm_symbol if last_mgr_op in _ORM_INSTANCE_METHODS else None
            ret_inst_cls = only_model_ref if last_mgr_op in _ORM_INSTANCE_METHODS else None
            ret_tuple_sym = orm_symbol if last_mgr_op in _ORM_TUPLE_RETURN_WRITES else None
            ret_qs_sym = (
                orm_symbol if (not is_write and last_mgr_op in _ORM_QUERYSET_CHAIN_METHODS) else None
            )
            return OrmCallClassification(
                kind="resolved",
                orm_symbol=orm_symbol,
                mode=mode,
                operation=op_name,
                description=f"{cur.id}.{'.'.join(chain_ops)}()",
                consumed_call_ids=frozenset(id(c) for c in mgr_calls[:-1]),
                returns_instance_symbol=ret_inst_sym,
                returns_instance_class=ret_inst_cls,
                returns_tuple_symbol=ret_tuple_sym,
                returns_queryset_symbol=ret_qs_sym,
            )

    # Case 2: Chained operations on a tracked local QuerySet variable (e.g., `qs = Order.objects.filter(...); qs.delete()`)
    if (
        isinstance(cur, ast.Name)
        and cur.id in local_querysets
        and last_op in _ORM_ALL_MANAGER_METHODS
    ):
        orm_symbol = local_querysets[cur.id]
        consumed_calls = frozenset(id(c) for c in chain_calls[:-1])
        is_write = any(op in _ORM_WRITE_METHODS for op in chain_ops)
        mode = "WRITE" if is_write else "READ"
        op_name = (
            last_op
            if last_op in _ORM_WRITE_METHODS
            else next((op for op in reversed(chain_ops) if op in _ORM_WRITE_METHODS), last_op)
        )
        ret_inst_sym = orm_symbol if last_op in _ORM_INSTANCE_METHODS else None
        ret_tuple_sym = orm_symbol if last_op in _ORM_TUPLE_RETURN_WRITES else None
        ret_qs_sym = (
            orm_symbol if (not is_write and last_op in _ORM_QUERYSET_CHAIN_METHODS) else None
        )
        qs_uncertainty = None
        if orm_symbol == orm_index.active_user_model_symbol and not orm_index.active_user_model_certain:
            qs_uncertainty = (
                f"{file_name}:{fn_label}:{call_node.lineno}: ORM QuerySet .{last_op}() via "
                f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                f"identity cannot be established statically."
            )
        return OrmCallClassification(
            kind="resolved",
            orm_symbol=orm_symbol,
            mode=mode,
            operation=op_name,
            description=f"{cur.id}.{'.'.join(chain_ops)}()",
            consumed_call_ids=consumed_calls,
            returns_instance_symbol=ret_inst_sym,
            returns_tuple_symbol=ret_tuple_sym,
            returns_queryset_symbol=ret_qs_sym,
            uncertainty_note=qs_uncertainty,
        )

    # Case 2b: Chained operations on a Django relation manager attribute (`project.versions.filter(...)`)
    if (
        isinstance(cur, ast.Attribute)
        and cur.attr != "objects"
        and last_op in _ORM_ALL_MANAGER_METHODS
    ):
        rel_res = _resolve_orm_expr_target(
            cur,
            bindings=bindings,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            local_orm_instances=local_orm_instances,
            local_querysets=local_querysets,
            local_active_user_models=local_active_user_models,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
        )
        if rel_res is not None:
            if rel_res.status == "ambiguous":
                cur_desc = _dotted_name(cur) or "<expr>"
                return OrmCallClassification(
                    kind="uncertain",
                    orm_symbol=None,
                    mode="WRITE" if any(op in _ORM_WRITE_METHODS for op in chain_ops) else "READ",
                    operation=last_op,
                    description=f"{cur_desc}.{'.'.join(chain_ops)}()",
                    reason=(
                        f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() on "
                        f"'{cur_desc}' references an ambiguous Django relation and cannot be mapped statically."
                    ),
                )
            if rel_res.kind == "queryset" and rel_res.orm_symbol:
                orm_symbol = rel_res.orm_symbol
                consumed_calls = frozenset(id(c) for c in chain_calls[:-1]) | rel_res.consumed_call_ids
                consumed_attrs = rel_res.consumed_attr_ids
                is_write = any(op in _ORM_WRITE_METHODS for op in chain_ops)
                mode = "WRITE" if is_write else "READ"
                op_name = (
                    last_op
                    if last_op in _ORM_WRITE_METHODS
                    else next((op for op in reversed(chain_ops) if op in _ORM_WRITE_METHODS), last_op)
                )
                ret_inst_sym = orm_symbol if last_op in _ORM_INSTANCE_METHODS else None
                ret_inst_cls = rel_res.class_ref if last_op in _ORM_INSTANCE_METHODS else None
                ret_tuple_sym = orm_symbol if last_op in _ORM_TUPLE_RETURN_WRITES else None
                ret_qs_sym = (
                    orm_symbol if (not is_write and last_op in _ORM_QUERYSET_CHAIN_METHODS) else None
                )
                qs_uncertainty = rel_res.uncertainty_note
                if (
                    qs_uncertainty is None
                    and orm_symbol == orm_index.active_user_model_symbol
                    and not orm_index.active_user_model_certain
                ):
                    qs_uncertainty = (
                        f"{file_name}:{fn_label}:{call_node.lineno}: ORM QuerySet .{last_op}() via "
                        f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                        f"identity cannot be established statically."
                    )
                cur_desc = _dotted_name(cur) or "<expr>"
                return OrmCallClassification(
                    kind="resolved",
                    orm_symbol=orm_symbol,
                    mode=mode,
                    operation=op_name,
                    description=f"{cur_desc}.{'.'.join(chain_ops)}()",
                    consumed_call_ids=consumed_calls,
                    consumed_attr_ids=consumed_attrs,
                    returns_instance_symbol=ret_inst_sym,
                    returns_instance_class=ret_inst_cls,
                    returns_tuple_symbol=ret_tuple_sym,
                    returns_queryset_symbol=ret_qs_sym,
                    uncertainty_note=qs_uncertainty,
                )

    # Case 2c: Chained QuerySet operations on a statically resolved returned QuerySet call (`get_qs().delete()`)
    if orm_return_summaries and functions_by_file and last_op in _ORM_ALL_MANAGER_METHODS:
        qs_ret_slot = None
        qs_prefix_calls = []
        qs_ops = []
        prefix_call = None
        if isinstance(cur, ast.Call):
            prefix_call = cur
            qs_prefix_calls = chain_calls[:-1]
            qs_ops = chain_ops
        elif len(chain_calls) >= 2 and isinstance(cur, ast.Name):
            prefix_call = chain_calls[0]
            qs_prefix_calls = chain_calls[1:-1]
            qs_ops = chain_ops[1:]
        if prefix_call is not None and qs_ops and not _is_get_user_model_call(
            prefix_call, bindings, shadowed=shadowed_set
        ):
            callee_id = _resolve_project_callable(
                prefix_call.func,
                current_file=file_name,
                bindings=bindings,
                functions_by_file=functions_by_file,
                classes_by_file=classes_by_file,
                current_class=current_class_ref[1] if current_class_ref else None,
                receiver_name=receiver_name,
                local_instance_types=local_instance_types,
                shadowed=shadowed_set,
                orm_index=orm_index,
                class_mro_index=class_mro_index,
            )
            ret_sum = orm_return_summaries.get(callee_id) if callee_id else None
            if ret_sum is not None and ret_sum.direct is not None and ret_sum.direct.kind == "queryset":
                qs_ret_slot = ret_sum.direct
        if qs_ret_slot is not None:
            orm_symbol = qs_ret_slot.orm_symbol
            consumed_calls = frozenset(id(c) for c in qs_prefix_calls)
            is_write = any(op in _ORM_WRITE_METHODS for op in qs_ops)
            mode = "WRITE" if is_write else "READ"
            op_name = (
                last_op
                if last_op in _ORM_WRITE_METHODS
                else next((op for op in reversed(qs_ops) if op in _ORM_WRITE_METHODS), last_op)
            )
            ret_inst_sym = orm_symbol if last_op in _ORM_INSTANCE_METHODS else None
            ret_inst_cls = qs_ret_slot.class_ref if last_op in _ORM_INSTANCE_METHODS else None
            ret_tuple_sym = orm_symbol if last_op in _ORM_TUPLE_RETURN_WRITES else None
            ret_qs_sym = (
                orm_symbol if (not is_write and last_op in _ORM_QUERYSET_CHAIN_METHODS) else None
            )
            qs_uncertainty = qs_ret_slot.uncertainty_note
            if (
                qs_uncertainty is None
                and orm_symbol == orm_index.active_user_model_symbol
                and not orm_index.active_user_model_certain
            ):
                qs_uncertainty = (
                    f"{file_name}:{fn_label}:{call_node.lineno}: ORM QuerySet .{last_op}() via "
                    f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                    f"identity cannot be established statically."
                )
            prefix_desc = _dotted_name(prefix_call.func) or "<call>"
            return OrmCallClassification(
                kind="resolved",
                orm_symbol=orm_symbol,
                mode=mode,
                operation=op_name,
                description=f"{prefix_desc}().{'.'.join(qs_ops)}()",
                consumed_call_ids=consumed_calls,
                returns_instance_symbol=ret_inst_sym,
                returns_instance_class=ret_inst_cls,
                returns_tuple_symbol=ret_tuple_sym,
                returns_queryset_symbol=ret_qs_sym,
                uncertainty_note=qs_uncertainty,
            )

    # Case 3: Direct instance `instance.save()` / `instance.delete()` (single call, or direct call receiver `fn().save()`)
    if last_op in {"save", "delete"} and (
        len(chain_calls) == 1
        or (
            orm_return_summaries
            and functions_by_file
            and isinstance(call_node.func, ast.Attribute)
            and isinstance(call_node.func.value, ast.Call)
        )
    ):
        recv = call_node.func.value
        # 3a-ret: Returned ORM instance from statically resolved project callable (`get_order().save()`)
        if orm_return_summaries and functions_by_file and isinstance(recv, ast.Call):
            if not _is_get_user_model_call(recv, bindings, shadowed=shadowed_set):
                callee_id = _resolve_project_callable(
                    recv.func,
                    current_file=file_name,
                    bindings=bindings,
                    functions_by_file=functions_by_file,
                    classes_by_file=classes_by_file,
                    current_class=current_class_ref[1] if current_class_ref else None,
                    receiver_name=receiver_name,
                    local_instance_types=local_instance_types,
                    shadowed=shadowed_set,
                    orm_index=orm_index,
                    class_mro_index=class_mro_index,
                )
                ret_sum = orm_return_summaries.get(callee_id) if callee_id else None
                if (
                    ret_sum is not None
                    and ret_sum.direct is not None
                    and ret_sum.direct.kind == "instance"
                ):
                    inst_slot = ret_sum.direct
                    inst_uncertainty = inst_slot.uncertainty_note
                    if (
                        inst_uncertainty is None
                        and inst_slot.orm_symbol == orm_index.active_user_model_symbol
                        and not orm_index.active_user_model_certain
                    ):
                        inst_uncertainty = (
                            f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() via "
                            f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                            f"identity cannot be established statically."
                        )
                    recv_desc = _dotted_name(recv.func) or "<call>"
                    return OrmCallClassification(
                        kind="resolved",
                        orm_symbol=inst_slot.orm_symbol,
                        mode="WRITE",
                        operation=last_op,
                        description=f"{recv_desc}().{last_op}()",
                        uncertainty_note=inst_uncertainty,
                    )
        # 3a. Known `self.save()` / `self.delete()` inside a Django Model class
        if (
            isinstance(recv, ast.Name)
            and receiver_name
            and recv.id == receiver_name
            and current_class_ref is not None
        ):
            if current_class_ref in orm_index.model_symbols:
                return OrmCallClassification(
                    kind="resolved",
                    orm_symbol=orm_index.model_symbols[current_class_ref],
                    mode="WRITE",
                    operation=last_op,
                    description=f"{recv.id}.{last_op}()",
                )
            return None

        # 3b. Statically typed local/annotated ORM model instance
        if isinstance(recv, ast.Name) and recv.id in local_orm_instances:
            inst_symbol = local_orm_instances[recv.id]
            inst_uncertainty = None
            if (
                inst_symbol == orm_index.active_user_model_symbol
                and not orm_index.active_user_model_certain
            ):
                inst_uncertainty = (
                    f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() via "
                    f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                    f"identity cannot be established statically."
                )
            return OrmCallClassification(
                kind="resolved",
                orm_symbol=inst_symbol,
                mode="WRITE",
                operation=last_op,
                description=f"{recv.id}.{last_op}()",
                uncertainty_note=inst_uncertainty,
            )

        # 3b-drf. Suppress statically verified DRF serializer `.save()` calls before uncertain ORM heuristic
        if (
            last_op == "save"
            and isinstance(recv, ast.Name)
            and recv.id in local_drf_serializers
        ):
            return None

        # 3b-rel. Statically resolved Django relation instance (`user.profile.save()`, `version.project.delete()`)
        if isinstance(recv, ast.Attribute):
            rel_res = _resolve_orm_expr_target(
                recv,
                bindings=bindings,
                classes_by_file=classes_by_file,
                orm_index=orm_index,
                local_orm_instances=local_orm_instances,
                local_querysets=local_querysets,
                local_active_user_models=local_active_user_models,
                current_class_ref=current_class_ref,
                receiver_name=receiver_name,
                shadowed=shadowed,
                file_name=file_name,
                fn_label=fn_label,
            )
            if rel_res is not None:
                if rel_res.status == "ambiguous":
                    recv_desc = _dotted_name(recv) or "<expr>"
                    reason = (
                        f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() on "
                        f"'{recv_desc}' references an ambiguous Django relation and cannot be mapped statically."
                    )
                    return OrmCallClassification(
                        kind="uncertain",
                        orm_symbol=None,
                        mode="WRITE",
                        operation=last_op,
                        description=f"{recv_desc}.{last_op}()",
                        reason=reason,
                    )
                if rel_res.kind == "queryset":
                    return None
                if rel_res.kind == "instance" and rel_res.orm_symbol:
                    inst_uncertainty = rel_res.uncertainty_note
                    if (
                        inst_uncertainty is None
                        and rel_res.orm_symbol == orm_index.active_user_model_symbol
                        and not orm_index.active_user_model_certain
                    ):
                        inst_uncertainty = (
                            f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() via "
                            f"get_user_model() depends on runtime AUTH_USER_MODEL; concrete user model "
                            f"identity cannot be established statically."
                        )
                    recv_desc = _dotted_name(recv) or "<expr>"
                    return OrmCallClassification(
                        kind="resolved",
                        orm_symbol=rel_res.orm_symbol,
                        mode="WRITE",
                        operation=last_op,
                        description=f"{recv_desc}.{last_op}()",
                        consumed_call_ids=rel_res.consumed_call_ids,
                        consumed_attr_ids=rel_res.consumed_attr_ids,
                        uncertainty_note=inst_uncertainty,
                    )

        # 3c. Conservative uncertain ORM model identity detection (`obj.save()` / `obj.delete()` with 0 positional args)
        if call_node.args:
            return None
        kw_names = {kw.arg for kw in call_node.keywords if kw.arg is not None}
        if "commit" in kw_names or (kw_names and not kw_names.issubset(_ORM_INSTANCE_CALL_KWARGS)):
            return None
        if isinstance(recv, ast.Name):
            recv_lower = recv.id.lower()
            if (
                recv_lower in _NON_ORM_RECEIVER_NAMES
                or recv.id == receiver_name
                or recv.id in bindings.module_aliases
                or recv.id in bindings.class_aliases
            ):
                return None
        file_has_django = orm_index.file_django_context.get(file_name, False)
        has_orm_kwargs = bool(kw_names & _ORM_INSTANCE_CALL_KWARGS)
        if not (file_has_django or has_orm_kwargs or in_flag_scope):
            return None

        recv_desc = _dotted_name(recv) or "<expr>"
        reason = (
            f"{file_name}:{fn_label}:{call_node.lineno}: ORM .{last_op}() on "
            f"'{recv_desc}' has uncertain model identity and cannot be mapped statically."
        )
        return OrmCallClassification(
            kind="uncertain",
            orm_symbol=None,
            mode="WRITE",
            operation=last_op,
            description=f"{recv_desc}.{last_op}()",
            reason=reason,
        )

    return None


def _infer_expr_class_ref(expr, bindings, classes_by_file, shadowed=None):
    """Resolve explicit class name or module.ClassName expression cleanly."""
    shadow_set = set(shadowed or ())
    if isinstance(expr, ast.Name):
        if expr.id in shadow_set or expr.id in bindings.ambiguous_names:
            return None
        return bindings.class_aliases.get(expr.id)
    if isinstance(expr, ast.Attribute):
        mod_file = _resolve_module_expr(expr.value, bindings.module_aliases, shadowed=shadow_set)
        if mod_file and expr.attr in classes_by_file.get(mod_file, {}):
            return (mod_file, expr.attr)
    return None


def _resolve_project_callable(
    func,
    *,
    current_file,
    bindings,
    functions_by_file,
    classes_by_file,
    current_class=None,
    receiver_name=None,
    local_instance_types=None,
    shadowed=None,
    orm_index=None,
    class_mro_index: ClassMroIndex | None = None,
):
    """Conservatively resolve a call expression to `function:<file>:<fn>` along MRO & managers."""
    shadow_set = set(shadowed or ())
    local_instance_types = local_instance_types or {}
    if isinstance(func, ast.Name):
        if func.id in shadow_set or func.id in bindings.ambiguous_names:
            return None
        target = bindings.function_aliases.get(func.id)
        if target:
            return _function_id(target[0], target[1])
        return None
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Attribute):
            mod_file = _resolve_module_expr(
                func.value.value, bindings.module_aliases, shadowed=shadow_set
            )
            cls_name = func.value.attr
            if mod_file and cls_name in classes_by_file.get(mod_file, {}):
                res = _resolve_class_method(
                    (mod_file, cls_name), func.attr, classes_by_file, class_mro_index=class_mro_index
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
            if orm_index is not None:
                mgr_match = _resolve_model_manager_method(
                    func,
                    bindings=bindings,
                    classes_by_file=classes_by_file,
                    orm_index=orm_index,
                    class_mro_index=class_mro_index,
                    shadowed=shadow_set,
                )
                if mgr_match is not None:
                    return mgr_match[3]
        if isinstance(func.value, ast.Name):
            base = func.value.id
            if current_class and base == receiver_name:
                res = _resolve_class_method(
                    (current_file, current_class),
                    func.attr,
                    classes_by_file,
                    class_mro_index=class_mro_index,
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
                return None
            if base in local_instance_types:
                res = _resolve_class_method(
                    local_instance_types[base],
                    func.attr,
                    classes_by_file,
                    class_mro_index=class_mro_index,
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
                return None
            if base in shadow_set or base in bindings.ambiguous_names:
                return None
            cls_ref = bindings.class_aliases.get(base)
            if cls_ref:
                res = _resolve_class_method(
                    cls_ref, func.attr, classes_by_file, class_mro_index=class_mro_index
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
                return None
        module_file = _resolve_module_expr(func.value, bindings.module_aliases, shadowed=shadow_set)
        if module_file and func.attr in functions_by_file.get(module_file, ()):
            return _function_id(module_file, func.attr)
        if isinstance(func.value, ast.Call):
            cls_ref = _infer_expr_class_ref(
                func.value.func, bindings, classes_by_file, shadowed=shadow_set
            )
            if cls_ref is not None:
                res = _resolve_class_method(
                    cls_ref, func.attr, classes_by_file, class_mro_index=class_mro_index
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
    return None


def _clone_orm_env(env):
    return {key: set(val) for key, val in env.items()}


def _join_orm_envs(env_a, env_b):
    merged = {}
    for key in set(env_a.keys()) | set(env_b.keys()):
        vals_a = env_a.get(key)
        vals_b = env_b.get(key)
        if vals_a is not None and vals_b is not None:
            merged[key] = set(vals_a) | set(vals_b)
        else:
            existing = vals_a if vals_a is not None else vals_b
            merged[key] = set(existing) | {"UNKNOWN"}
    return merged


def _merge_orm_slots(slots):
    first = slots[0]
    cls_refs = {s.class_ref for s in slots if s.class_ref is not None}
    cls_ref = next(iter(cls_refs)) if len(cls_refs) == 1 else None
    notes = [s.uncertainty_note for s in slots if s.uncertainty_note]
    deepest = max(slots, key=lambda s: (s.hop_depth, len(s.provenance_chain)))
    return OrmReturnSlot(
        orm_symbol=first.orm_symbol,
        kind=first.kind,
        class_ref=cls_ref,
        uncertainty_note=notes[0] if notes else None,
        hop_depth=deepest.hop_depth,
        provenance_chain=deepest.provenance_chain,
    )


def _advance_return_slot(
    slot: OrmReturnSlot,
    current_fn_id: str | None,
    callee_id: str,
    max_hops: int,
) -> OrmReturnSlot | None:
    """Propagate a callee OrmReturnSlot into current_fn_id if acyclic and within max_hops."""
    if current_fn_id and (
        callee_id == current_fn_id or current_fn_id in slot.provenance_chain
    ):
        return None
    new_depth = slot.hop_depth + 1
    if new_depth > max_hops:
        return None
    new_chain = (current_fn_id, *slot.provenance_chain) if current_fn_id else slot.provenance_chain
    return OrmReturnSlot(
        orm_symbol=slot.orm_symbol,
        kind=slot.kind,
        class_ref=slot.class_ref,
        uncertainty_note=slot.uncertainty_note,
        hop_depth=new_depth,
        provenance_chain=new_chain,
    )


def _reduce_slot_candidates(candidates):
    """Return unique OrmReturnSlot if all non-None entries agree on (symbol, kind) without UNKNOWN."""
    if not candidates or "UNKNOWN" in candidates:
        return None
    slots = [item for item in candidates if isinstance(item, OrmReturnSlot)]
    if not slots:
        return None
    if len({(slot.orm_symbol, slot.kind) for slot in slots}) != 1:
        return None
    return _merge_orm_slots(slots)


def _resolve_callee_summary_for_call(
    call_node,
    *,
    env,
    scoped,
    functions_by_file,
    classes_by_file,
    current_class_ref,
    receiver_name,
    shadowed,
    file_name,
    prior_summaries,
    orm_index=None,
    class_mro_index=None,
):
    if not prior_summaries or not isinstance(call_node, ast.Call):
        return None, None
    local_inst_types = {}
    for var_name, candidates in env.items():
        if len(candidates) == 1:
            only = next(iter(candidates))
            if isinstance(only, OrmReturnSlot) and only.class_ref is not None:
                local_inst_types[var_name] = only.class_ref
    callee_id = _resolve_project_callable(
        call_node.func,
        current_file=file_name,
        bindings=scoped,
        functions_by_file=functions_by_file,
        classes_by_file=classes_by_file,
        current_class=current_class_ref[1] if current_class_ref else None,
        receiver_name=receiver_name,
        local_instance_types=local_inst_types,
        shadowed=shadowed,
        orm_index=orm_index,
        class_mro_index=class_mro_index,
    )
    if not callee_id:
        return None, None
    return callee_id, prior_summaries.get(callee_id)


def _eval_single_hop_orm_value(
    expr,
    *,
    env,
    local_gum,
    scoped,
    classes_by_file,
    orm_index,
    current_class_ref,
    receiver_name,
    shadowed,
    file_name,
    fn_label,
    functions_by_file=None,
    prior_summaries=None,
    current_fn_id=None,
    max_hops=MAX_ORM_RETURN_HOPS,
    class_mro_index=None,
):
    """Evaluate direct or bounded multi-hop ORM return identity of expr."""
    if expr is None or (isinstance(expr, ast.Constant) and expr.value is None):
        return {"NONE"}
    if isinstance(expr, ast.IfExp):
        extra = {
            "functions_by_file": functions_by_file,
            "prior_summaries": prior_summaries,
            "current_fn_id": current_fn_id,
            "max_hops": max_hops,
            "class_mro_index": class_mro_index,
        }
        return _eval_single_hop_orm_value(
            expr.body,
            env=env,
            local_gum=local_gum,
            scoped=scoped,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
            **extra,
        ) | _eval_single_hop_orm_value(
            expr.orelse,
            env=env,
            local_gum=local_gum,
            scoped=scoped,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
            **extra,
        )
    if isinstance(expr, ast.Name):
        if expr.id in env:
            return set(env[expr.id])
        return {"UNKNOWN"}
    if isinstance(expr, (ast.Call, ast.Attribute)):
        inst_map = {}
        qs_map = {}
        inst_types = {}
        for var_name, candidates in env.items():
            if len(candidates) == 1:
                only = next(iter(candidates))
                if isinstance(only, OrmReturnSlot):
                    if only.kind == "instance":
                        inst_map[var_name] = only.orm_symbol
                        if only.class_ref is not None:
                            inst_types[var_name] = only.class_ref
                    elif only.kind == "queryset":
                        qs_map[var_name] = only.orm_symbol
        if isinstance(expr, ast.Attribute):
            rel_res = _resolve_orm_expr_target(
                expr,
                bindings=scoped,
                classes_by_file=classes_by_file,
                orm_index=orm_index,
                local_orm_instances=inst_map,
                local_querysets=qs_map,
                local_active_user_models=local_gum,
                current_class_ref=current_class_ref,
                receiver_name=receiver_name,
                shadowed=shadowed,
                file_name=file_name,
                fn_label=fn_label,
            )
            if rel_res is not None and rel_res.status == "resolved" and rel_res.orm_symbol and rel_res.kind:
                return {
                    OrmReturnSlot(
                        orm_symbol=rel_res.orm_symbol,
                        kind=rel_res.kind,
                        class_ref=rel_res.class_ref,
                        uncertainty_note=rel_res.uncertainty_note,
                        hop_depth=1,
                        provenance_chain=(current_fn_id,) if current_fn_id else (),
                    )
                }
            return {"UNKNOWN"}
        orm_res = classify_orm_call(
            expr,
            bindings=scoped,
            classes_by_file=classes_by_file,
            orm_index=orm_index,
            local_orm_instances=inst_map,
            local_querysets=qs_map,
            local_active_user_models=local_gum,
            local_instance_types=inst_types,
            current_class_ref=current_class_ref,
            receiver_name=receiver_name,
            shadowed=shadowed,
            file_name=file_name,
            fn_label=fn_label,
            in_flag_scope=False,
            orm_return_summaries=prior_summaries,
            functions_by_file=functions_by_file,
            class_mro_index=class_mro_index,
        )
        if orm_res is not None and orm_res.kind == "resolved":
            base_chain = (current_fn_id,) if current_fn_id else ()
            if orm_res.returns_instance_symbol:
                return {
                    OrmReturnSlot(
                        orm_symbol=orm_res.returns_instance_symbol,
                        kind="instance",
                        class_ref=orm_res.returns_instance_class,
                        uncertainty_note=orm_res.uncertainty_note,
                        hop_depth=1,
                        provenance_chain=base_chain,
                    )
                }
            if orm_res.returns_queryset_symbol:
                return {
                    OrmReturnSlot(
                        orm_symbol=orm_res.returns_queryset_symbol,
                        kind="queryset",
                        class_ref=orm_res.returns_instance_class,
                        uncertainty_note=orm_res.uncertainty_note,
                        hop_depth=1,
                        provenance_chain=base_chain,
                    )
                }
        cls_ref = _infer_expr_class_ref(expr.func, scoped, classes_by_file, shadowed=shadowed)
        if cls_ref is not None and cls_ref in orm_index.model_symbols:
            return {
                OrmReturnSlot(
                    orm_symbol=orm_index.model_symbols[cls_ref],
                    kind="instance",
                    class_ref=cls_ref,
                    hop_depth=1,
                    provenance_chain=(current_fn_id,) if current_fn_id else (),
                )
            }
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id not in shadowed
            and expr.func.id not in scoped.ambiguous_names
            and expr.func.id in scoped.external_models
        ):
            return {
                OrmReturnSlot(
                    orm_symbol=scoped.external_models[expr.func.id],
                    kind="instance",
                    class_ref=None,
                    hop_depth=1,
                    provenance_chain=(current_fn_id,) if current_fn_id else (),
                )
            }
        if (
            prior_summaries
            and functions_by_file is not None
            and not _is_get_user_model_call(expr, scoped, shadowed=shadowed)
        ):
            callee_id, callee_summary = _resolve_callee_summary_for_call(
                expr,
                env=env,
                scoped=scoped,
                functions_by_file=functions_by_file,
                classes_by_file=classes_by_file,
                current_class_ref=current_class_ref,
                receiver_name=receiver_name,
                shadowed=shadowed,
                file_name=file_name,
                prior_summaries=prior_summaries,
                orm_index=orm_index,
                class_mro_index=class_mro_index,
            )
            if callee_id and callee_summary is not None and callee_summary.direct is not None:
                advanced = _advance_return_slot(
                    callee_summary.direct,
                    current_fn_id,
                    callee_id,
                    max_hops,
                )
                if advanced is not None:
                    return {advanced}
    return {"UNKNOWN"}


def _record_orm_return_stmt(value, returns_out, eval_kwargs):
    if value is None or (isinstance(value, ast.Constant) and value.value is None):
        returns_out.append(("scalar", frozenset({"NONE"})))
        return
    if isinstance(value, ast.Tuple):
        returns_out.append(
            (
                "tuple",
                [frozenset(_eval_single_hop_orm_value(el, **eval_kwargs)) for el in value.elts],
            )
        )
        return
    if isinstance(value, ast.IfExp) and (
        isinstance(value.body, ast.Tuple) or isinstance(value.orelse, ast.Tuple)
    ):
        _record_orm_return_stmt(value.body, returns_out, eval_kwargs)
        _record_orm_return_stmt(value.orelse, returns_out, eval_kwargs)
        return
    prior_summaries = eval_kwargs.get("prior_summaries")
    functions_by_file = eval_kwargs.get("functions_by_file")
    if (
        isinstance(value, ast.Call)
        and prior_summaries
        and functions_by_file is not None
        and not _is_get_user_model_call(value, eval_kwargs["scoped"], shadowed=eval_kwargs["shadowed"])
    ):
        callee_id, callee_summary = _resolve_callee_summary_for_call(
            value,
            env=eval_kwargs["env"],
            scoped=eval_kwargs["scoped"],
            functions_by_file=functions_by_file,
            classes_by_file=eval_kwargs["classes_by_file"],
            current_class_ref=eval_kwargs["current_class_ref"],
            receiver_name=eval_kwargs["receiver_name"],
            shadowed=eval_kwargs["shadowed"],
            file_name=eval_kwargs["file_name"],
            prior_summaries=prior_summaries,
        )
        if (
            callee_id
            and callee_summary is not None
            and callee_summary.direct is None
            and callee_summary.tuple_slots
        ):
            max_idx = max(callee_summary.tuple_slots)
            cols = []
            for idx in range(max_idx + 1):
                slot = callee_summary.tuple_slots.get(idx)
                if slot is None:
                    cols.append(frozenset({"UNKNOWN"}))
                else:
                    advanced = _advance_return_slot(
                        slot,
                        eval_kwargs.get("current_fn_id"),
                        callee_id,
                        eval_kwargs.get("max_hops", MAX_ORM_RETURN_HOPS),
                    )
                    cols.append(frozenset({advanced} if advanced is not None else {"UNKNOWN"}))
            returns_out.append(("tuple", cols))
            return
    returns_out.append(("scalar", frozenset(_eval_single_hop_orm_value(value, **eval_kwargs))))


def _walk_orm_return_block(stmts, env, local_gum, returns_out, *, static_ctx):
    """Walk statements (excluding nested defs/classes) to summarize returned ORM identities."""
    terminated = False
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Return):
            _record_orm_return_stmt(
                stmt.value,
                returns_out,
                {**static_ctx, "env": env, "local_gum": local_gum},
            )
            terminated = True
            break
        if isinstance(stmt, ast.Raise):
            terminated = True
            break
        if isinstance(stmt, ast.Assign):
            eval_kwargs = {**static_ctx, "env": env, "local_gum": local_gum}
            if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                tname = stmt.targets[0].id
                local_gum.discard(tname)
                if isinstance(stmt.value, ast.Call) and _is_get_user_model_call(
                    stmt.value, static_ctx["scoped"], shadowed=static_ctx["shadowed"]
                ):
                    local_gum.add(tname)
                    env[tname] = {"UNKNOWN"}
                else:
                    env[tname] = set(_eval_single_hop_orm_value(stmt.value, **eval_kwargs))
            elif (
                len(stmt.targets) == 1
                and isinstance(stmt.targets[0], (ast.Tuple, ast.List))
                and stmt.targets[0].elts
            ):
                for elt in stmt.targets[0].elts:
                    if isinstance(elt, ast.Name):
                        local_gum.discard(elt.id)
                        env[elt.id] = {"UNKNOWN"}
                if (
                    isinstance(stmt.targets[0].elts[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)
                ):
                    orm_res = classify_orm_call(
                        stmt.value,
                        bindings=static_ctx["scoped"],
                        classes_by_file=static_ctx["classes_by_file"],
                        orm_index=static_ctx["orm_index"],
                        local_active_user_models=local_gum,
                        current_class_ref=static_ctx["current_class_ref"],
                        receiver_name=static_ctx["receiver_name"],
                        shadowed=static_ctx["shadowed"],
                        file_name=static_ctx["file_name"],
                        fn_label=static_ctx["fn_label"],
                        in_flag_scope=False,
                    )
                    if orm_res is not None and orm_res.returns_tuple_symbol:
                        env[stmt.targets[0].elts[0].id] = {
                            OrmReturnSlot(
                                orm_symbol=orm_res.returns_tuple_symbol,
                                kind="instance",
                                uncertainty_note=orm_res.uncertainty_note,
                                hop_depth=1,
                                provenance_chain=(
                                    (static_ctx["current_fn_id"],)
                                    if static_ctx.get("current_fn_id")
                                    else ()
                                ),
                            )
                        }
                    elif (
                        orm_res is None
                        and not any(isinstance(el, ast.Starred) for el in stmt.targets[0].elts)
                        and static_ctx.get("prior_summaries")
                        and static_ctx.get("functions_by_file") is not None
                    ):
                        callee_id, callee_summary = _resolve_callee_summary_for_call(
                            stmt.value,
                            env=env,
                            scoped=static_ctx["scoped"],
                            functions_by_file=static_ctx["functions_by_file"],
                            classes_by_file=static_ctx["classes_by_file"],
                            current_class_ref=static_ctx["current_class_ref"],
                            receiver_name=static_ctx["receiver_name"],
                            shadowed=static_ctx["shadowed"],
                            file_name=static_ctx["file_name"],
                            prior_summaries=static_ctx["prior_summaries"],
                        )
                        if callee_id and callee_summary is not None and callee_summary.tuple_slots:
                            for idx, elt in enumerate(stmt.targets[0].elts):
                                if isinstance(elt, ast.Name):
                                    slot = callee_summary.tuple_slots.get(idx)
                                    if slot is not None:
                                        advanced = _advance_return_slot(
                                            slot,
                                            static_ctx.get("current_fn_id"),
                                            callee_id,
                                            static_ctx.get("max_hops", MAX_ORM_RETURN_HOPS),
                                        )
                                        if advanced is not None:
                                            env[elt.id] = {advanced}
            continue
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            tname = stmt.target.id
            local_gum.discard(tname)
            if stmt.value is not None:
                if isinstance(stmt.value, ast.Call) and _is_get_user_model_call(
                    stmt.value, static_ctx["scoped"], shadowed=static_ctx["shadowed"]
                ):
                    local_gum.add(tname)
                    env[tname] = {"UNKNOWN"}
                else:
                    env[tname] = set(
                        _eval_single_hop_orm_value(
                            stmt.value, **{**static_ctx, "env": env, "local_gum": local_gum}
                        )
                    )
            else:
                orm_sym, ann_cls = _resolve_orm_model_expr(
                    stmt.annotation,
                    static_ctx["scoped"],
                    static_ctx["classes_by_file"],
                    static_ctx["orm_index"],
                    shadowed=static_ctx["shadowed"],
                )
                if orm_sym and (ann_cls is None or ann_cls in static_ctx["orm_index"].model_symbols):
                    env[tname] = {OrmReturnSlot(orm_symbol=orm_sym, kind="instance", class_ref=ann_cls)}
                else:
                    env[tname] = {"UNKNOWN"}
            continue
        if isinstance(stmt, ast.If):
            body_env = _clone_orm_env(env)
            body_gum = set(local_gum)
            body_term = _walk_orm_return_block(
                stmt.body, body_env, body_gum, returns_out, static_ctx=static_ctx
            )
            else_env = _clone_orm_env(env)
            else_gum = set(local_gum)
            else_term = (
                _walk_orm_return_block(
                    stmt.orelse, else_env, else_gum, returns_out, static_ctx=static_ctx
                )
                if stmt.orelse
                else False
            )
            if body_term and else_term:
                terminated = True
                break
            if body_term and not else_term:
                env.clear()
                env.update(else_env)
                local_gum.intersection_update(else_gum)
            elif else_term and not body_term:
                env.clear()
                env.update(body_env)
                local_gum.intersection_update(body_gum)
            else:
                joined = _join_orm_envs(body_env, else_env)
                env.clear()
                env.update(joined)
                local_gum.intersection_update(body_gum & else_gum)
            continue
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            if _walk_orm_return_block(
                stmt.body, env, local_gum, returns_out, static_ctx=static_ctx
            ):
                terminated = True
                break
            continue
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            loop_env = _clone_orm_env(env)
            loop_gum = set(local_gum)
            _walk_orm_return_block(
                stmt.body, loop_env, loop_gum, returns_out, static_ctx=static_ctx
            )
            joined = _join_orm_envs(env, loop_env)
            env.clear()
            env.update(joined)
            local_gum.intersection_update(loop_gum)
            if stmt.orelse:
                else_env = _clone_orm_env(env)
                else_gum = set(local_gum)
                _walk_orm_return_block(
                    stmt.orelse, else_env, else_gum, returns_out, static_ctx=static_ctx
                )
                joined = _join_orm_envs(env, else_env)
                env.clear()
                env.update(joined)
                local_gum.intersection_update(else_gum)
            continue
        if isinstance(stmt, ast.Try):
            base_env = _clone_orm_env(env)
            base_gum = set(local_gum)
            body_env = _clone_orm_env(base_env)
            body_gum = set(base_gum)
            body_term = _walk_orm_return_block(
                stmt.body, body_env, body_gum, returns_out, static_ctx=static_ctx
            )
            live_envs = [] if body_term else [(body_env, body_gum)]
            if stmt.orelse and not body_term:
                orelse_env = _clone_orm_env(body_env)
                orelse_gum = set(body_gum)
                orelse_term = _walk_orm_return_block(
                    stmt.orelse, orelse_env, orelse_gum, returns_out, static_ctx=static_ctx
                )
                live_envs = [] if orelse_term else [(orelse_env, orelse_gum)]
            for handler in stmt.handlers:
                h_env = _clone_orm_env(base_env)
                h_gum = set(base_gum)
                if not _walk_orm_return_block(
                    handler.body, h_env, h_gum, returns_out, static_ctx=static_ctx
                ):
                    live_envs.append((h_env, h_gum))
            if not live_envs and not stmt.finalbody:
                terminated = True
                break
            if live_envs:
                acc_env, acc_gum = live_envs[0]
                for nxt_env, nxt_gum in live_envs[1:]:
                    acc_env = _join_orm_envs(acc_env, nxt_env)
                    acc_gum = acc_gum & nxt_gum
                env.clear()
                env.update(acc_env)
                local_gum.clear()
                local_gum.update(acc_gum)
            if stmt.finalbody:
                if _walk_orm_return_block(
                    stmt.finalbody, env, local_gum, returns_out, static_ctx=static_ctx
                ):
                    terminated = True
                    break
            elif not live_envs:
                terminated = True
                break
    return terminated


def _build_orm_return_summaries(
    parsed_files,
    *,
    known_files,
    functions_by_file,
    classes_by_file,
    module_bindings_by_file,
    orm_index,
    max_hops=MAX_ORM_RETURN_HOPS,
    class_mro_index=None,
):
    """Build bounded multi-hop FunctionOrmReturnSummary objects safely without infinite recursion."""
    prepared_fns = []
    for file_name, tree in parsed_files:
        base_bindings = module_bindings_by_file[file_name]
        fn_entries = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_entries.append((node.name, node, None, None))
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        method_kind = _classify_method_kind(item)
                        receiver_name, _kind = _method_receiver(item, method_kind)
                        fn_entries.append(
                            (f"{node.name}.{item.name}", item, (file_name, node.name), receiver_name)
                        )

        for fn_label, fn_node, current_class_ref, receiver_name in fn_entries:
            fn_id = _function_id(file_name, fn_label)
            all_args = (
                list(fn_node.args.posonlyargs)
                + list(fn_node.args.args)
                + list(fn_node.args.kwonlyargs)
            )
            if fn_node.args.vararg is not None:
                all_args.append(fn_node.args.vararg)
            if fn_node.args.kwarg is not None:
                all_args.append(fn_node.args.kwarg)
            param_shadow = {arg.arg for arg in all_args}
            scoped = merge_function_scope_bindings(
                base_bindings,
                fn_node.body,
                file_name,
                known_files,
                functions_by_file,
                classes_by_file,
                shadowed_params=param_shadow,
            )
            shadowed = param_shadow | set(scoped.assigned_non_imports)
            base_env = {}
            for arg in all_args:
                if arg.arg != receiver_name and arg.annotation is not None:
                    orm_sym, cls_ref = _resolve_orm_model_expr(
                        arg.annotation,
                        scoped,
                        classes_by_file,
                        orm_index,
                        shadowed=shadowed,
                    )
                    if orm_sym and (cls_ref is None or cls_ref in orm_index.model_symbols):
                        base_env[arg.arg] = {
                            OrmReturnSlot(
                                orm_symbol=orm_sym,
                                kind="instance",
                                class_ref=cls_ref,
                                hop_depth=1,
                                provenance_chain=(fn_id,),
                            )
                        }
            has_calls = any(isinstance(sub, ast.Call) for sub in ast.walk(fn_node))
            prepared_fns.append(
                (
                    fn_id,
                    fn_node,
                    file_name,
                    fn_label,
                    current_class_ref,
                    receiver_name,
                    scoped,
                    shadowed,
                    base_env,
                    has_calls,
                )
            )

    summaries = {}
    hop_limit = max(1, int(max_hops))
    pending = list(prepared_fns)

    for hop_round in range(1, hop_limit + 1):
        frozen_prior = dict(summaries) if hop_round > 1 else {}
        next_pending = []
        changed = False

        for entry in pending:
            (
                fn_id,
                fn_node,
                file_name,
                fn_label,
                current_class_ref,
                receiver_name,
                scoped,
                shadowed,
                base_env,
                has_calls,
            ) = entry
            env = _clone_orm_env(base_env)
            returns_out = []
            terminated = _walk_orm_return_block(
                fn_node.body,
                env,
                set(),
                returns_out,
                static_ctx={
                    "scoped": scoped,
                    "classes_by_file": classes_by_file,
                    "orm_index": orm_index,
                    "current_class_ref": current_class_ref,
                    "receiver_name": receiver_name,
                    "shadowed": shadowed,
                    "file_name": file_name,
                    "fn_label": fn_label,
                    "functions_by_file": functions_by_file,
                    "prior_summaries": frozen_prior,
                    "current_fn_id": fn_id,
                    "max_hops": hop_limit,
                    "class_mro_index": class_mro_index,
                },
            )
            if not returns_out:
                continue
            if not terminated:
                returns_out.append(("scalar", frozenset({"NONE"})))

            direct_slot = None
            tuple_slots = {}
            scalar_entries = [payload for rkind, payload in returns_out if rkind == "scalar"]
            tuple_entries = [payload for rkind, payload in returns_out if rkind == "tuple"]

            if not tuple_entries:
                merged = set().union(*scalar_entries)
                direct_slot = _reduce_slot_candidates(merged)
            elif all(s == frozenset({"NONE"}) for s in scalar_entries):
                arities = {len(slots) for slots in tuple_entries}
                if len(arities) == 1:
                    arity = next(iter(arities))
                    for idx in range(arity):
                        col = set().union(*(slots[idx] for slots in tuple_entries))
                        reduced = _reduce_slot_candidates(col)
                        if reduced is not None:
                            tuple_slots[idx] = reduced

            if direct_slot is not None or tuple_slots:
                all_slots = [s for s in (direct_slot, *tuple_slots.values()) if s is not None]
                deepest = max(all_slots, key=lambda s: (s.hop_depth, len(s.provenance_chain)))
                new_summary = FunctionOrmReturnSummary(
                    direct=direct_slot,
                    tuple_slots=tuple_slots,
                    hop_depth=deepest.hop_depth,
                    provenance_chain=deepest.provenance_chain,
                )
                if summaries.get(fn_id) != new_summary:
                    summaries[fn_id] = new_summary
                    changed = True
            elif has_calls:
                next_pending.append(entry)

        if not changed and hop_round >= 1:
            break
        pending = next_pending

    return summaries


def _build_dependency_context(parsed_files, files):
    """Build shared function/class/MRO/import/ORM context once for dependency and unsupported analysis."""
    known_files = set(files)
    functions = _index_functions(parsed_files)
    functions_by_file = {file_name: set(names) for file_name, names in functions.items()}
    classes_by_file = _index_classes(parsed_files)
    module_bindings_by_file = _build_module_scope_bindings(
        parsed_files, known_files, functions_by_file, classes_by_file
    )
    class_mro_index = _compute_class_mro_index(
        parsed_files, module_bindings_by_file, classes_by_file
    )
    orm_index = _index_django_models(
        parsed_files, module_bindings_by_file, classes_by_file, class_mro_index=class_mro_index
    )
    orm_return_summaries = _build_orm_return_summaries(
        parsed_files,
        known_files=known_files,
        functions_by_file=functions_by_file,
        classes_by_file=classes_by_file,
        module_bindings_by_file=module_bindings_by_file,
        orm_index=orm_index,
        class_mro_index=class_mro_index,
    )
    return {
        "known_files": known_files,
        "functions": functions,
        "functions_by_file": functions_by_file,
        "classes_by_file": classes_by_file,
        "module_bindings_by_file": module_bindings_by_file,
        "class_mro_index": class_mro_index,
        "orm_index": orm_index,
        "orm_return_summaries": orm_return_summaries,
    }


def _validate_dependency_context_root(dependency_context, source_dir):
    """Ensure a precomputed dependency context belongs strictly to source_dir."""
    source_root = dependency_context.get("source_root")
    if source_root is None:
        return
    resolved_target = str(Path(source_dir).resolve())
    if source_root != resolved_target:
        raise ValueError(
            f"DependencyContext was built for '{source_root}', not '{resolved_target}'."
        )


def build_dependency_context(
    source_dir,
    *,
    parsed_project: ParsedProject | None = None,
    skip_syntax_errors: bool = False,
):
    """Build a request-scoped DependencyContext for reuse across static analysis stages."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")
    if parsed_project is not None:
        validate_parsed_project_root(parsed_project, source_dir)
    else:
        parsed_project = parse_project(source_dir)
    if not skip_syntax_errors:
        ensure_strict_ok(parsed_project)
    parsed_files = parsed_project.parsed_files
    files = [file_name for file_name, _tree in parsed_files]
    dep_ctx = _build_dependency_context(parsed_files, files)
    dep_ctx["source_root"] = str(source_dir.resolve())
    return dep_ctx


def _file_has_flag_check(tree):
    """Lightweight check whether a file mentions flag APIs for conservative ORM uncertainty filtering."""
    for sub in ast.walk(tree):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id in {
                "is_enabled",
                "switch_is_active",
                "sample_is_active",
                "flag_is_active",
            }:
                return True
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in {
                "feature",
                "has_feature",
            }:
                return True
    return False


def build_graph(
    source_dir,
    skip_syntax_errors=False,
    *,
    parsed_project: ParsedProject | None = None,
    discovery_bundle: DiscoveryBundle | None = None,
    dependency_context: dict | None = None,
):
    """Read a Python folder and return a NetworkX directed graph."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    if discovery_bundle is not None:
        validate_parsed_project_root(discovery_bundle.parsed_project, source_dir)
        if parsed_project is None:
            parsed_project = discovery_bundle.parsed_project
        else:
            validate_parsed_project_root(parsed_project, source_dir)
    elif parsed_project is not None:
        validate_parsed_project_root(parsed_project, source_dir)
    else:
        parsed_project = parse_project(source_dir)

    if not skip_syntax_errors:
        ensure_strict_ok(parsed_project)

    if discovery_bundle is None:
        discovery_bundle = discover_flags_with_bundle(
            source_dir,
            parsed_project=parsed_project,
            skip_syntax_errors=skip_syntax_errors,
        )

    parsed_files = parsed_project.parsed_files
    files = [file_name for file_name, _tree in parsed_files]
    if dependency_context is not None:
        _validate_dependency_context_root(dependency_context, source_dir)
        dep_ctx = dependency_context
    else:
        dep_ctx = _build_dependency_context(parsed_files, files)
    functions = dep_ctx["functions"]

    graph = nx.DiGraph()
    _add_files_and_functions(graph, parsed_files)
    _add_flag_edges(
        graph,
        source_dir,
        skip_syntax_errors=skip_syntax_errors,
        discovery_bundle=discovery_bundle,
    )
    module_scope_files = {
        attrs["file"]
        for _nid, attrs in graph.nodes(data=True)
        if attrs.get("kind") == "function"
        and attrs.get("label") == "<module>"
        and attrs.get("file")
    }
    _add_call_edges(
        graph,
        parsed_files,
        files,
        functions,
        module_scope_files=module_scope_files,
        dep_ctx=dep_ctx,
    )
    graph.graph["shared_variables"] = _find_shared_variables(
        parsed_files,
        module_scope_files=module_scope_files,
        dep_ctx=dep_ctx,
    )
    return graph


def save_graph(graph, output_path):
    """Write the graph to a JSON file and return that path."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = graph_to_dict(graph)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return output_path


def graph_to_dict(graph):
    """Turn the NetworkX graph into ordinary lists a JSON file can store."""
    nodes = []
    for node_id, attrs in graph.nodes(data=True):
        node = {
            "id": node_id,
            "kind": attrs["kind"],
            "label": attrs["label"],
        }
        if "file" in attrs:
            node["file"] = attrs["file"]
        nodes.append(node)
    nodes.sort(key=lambda node: (node["kind"], node["label"], node["id"]))

    edges = []
    for source, target, attrs in graph.edges(data=True):
        edges.append(
            {
                "source": source,
                "target": target,
                "relation": attrs["relation"],
            }
        )
    edges.sort(key=lambda edge: (edge["relation"], edge["source"], edge["target"]))

    return {
        "nodes": nodes,
        "edges": edges,
        "shared_variables": graph.graph.get("shared_variables", []),
    }


def format_report(graph):
    """Print flag chains, calls, and shared variables as plain text."""
    blocks = []
    for flag_name, function_id in _flag_links(graph):
        function_attrs = graph.nodes[function_id]
        file_name = function_attrs["file"]
        blocks.append(
            f"{flag_name}\n    →\n{function_attrs['label']}\n    →\n{file_name}"
        )

    for caller_id, callee_id in _call_links(graph):
        caller = graph.nodes[caller_id]["label"]
        callee = graph.nodes[callee_id]["label"]
        blocks.append(f"{caller}\n    →\n{callee}")

    blocks.append(_shared_block(graph.graph.get("shared_variables", [])))
    return "\n\n".join(blocks)


def _parse_python_files(source_dir, skip_syntax_errors=False):
    parsed = []
    resolved_root = source_dir.resolve()
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(resolved_root):
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (PermissionError, OSError, UnicodeDecodeError):
            if skip_syntax_errors:
                continue
            raise
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            if skip_syntax_errors:
                continue
            raise SyntaxError(f"Could not read {path}: {exc.msg}") from exc
        parsed.append((path.relative_to(source_dir).as_posix(), tree))
    return parsed


def _index_functions(parsed_files):
    """Map each file to top-level functions and qualified Class.method names."""
    functions = {}
    for file_name, tree in parsed_files:
        names = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(node.name)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        names.append(f"{node.name}.{item.name}")
        functions[file_name] = names
    return functions


def _index_classes(parsed_files):
    """Map each file -> {class_name: {method_name: method_kind}}."""
    classes = {}
    for file_name, tree in parsed_files:
        file_classes = {}
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            methods = {}
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods[item.name] = _classify_method_kind(item)
            file_classes[node.name] = methods
        classes[file_name] = file_classes
    return classes


def _classify_method_kind(fn_node):
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Name):
            if dec.id == "staticmethod":
                return "staticmethod"
            if dec.id == "classmethod":
                return "classmethod"
    return "instance"


def _add_files_and_functions(graph, parsed_files):
    for file_name, tree in parsed_files:
        graph.add_node(_file_id(file_name), kind="file", label=file_name)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_id = _function_id(file_name, node.name)
                graph.add_node(
                    function_id,
                    kind="function",
                    label=node.name,
                    file=file_name,
                )
                graph.add_edge(function_id, _file_id(file_name), relation="defined_in")
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    method_id = _function_id(file_name, qual_name)
                    graph.add_node(
                        method_id,
                        kind="function",
                        label=qual_name,
                        file=file_name,
                        class_name=node.name,
                        method_kind=_classify_method_kind(item),
                    )
                    graph.add_edge(method_id, _file_id(file_name), relation="defined_in")


def _add_flag_edges(
    graph,
    source_dir,
    skip_syntax_errors=False,
    *,
    discovery_bundle: DiscoveryBundle | None = None,
):
    """Connect each flag to the function that checks it."""
    seen = set()
    order = []
    if discovery_bundle is not None:
        usages = discovery_bundle.usages
    elif skip_syntax_errors:
        from app.discovery.scanner import discover_flags_with_diagnostics

        usages, _diag = discover_flags_with_diagnostics(source_dir)
    else:
        from app.discovery.scanner import discover_flags

        usages = discover_flags(source_dir)
    for usage in usages:
        if usage.flag_name not in seen:
            seen.add(usage.flag_name)
            order.append(usage.flag_name)
            graph.add_node(
                _flag_id(usage.flag_name),
                kind="flag",
                label=usage.flag_name,
            )
        function_id = _function_id(usage.file_name, usage.function_name)
        if function_id not in graph:
            graph.add_node(
                function_id,
                kind="function",
                label=usage.function_name,
                file=usage.file_name,
            )
            file_id = _file_id(usage.file_name)
            if file_id in graph:
                graph.add_edge(function_id, file_id, relation="defined_in")
        graph.add_edge(_flag_id(usage.flag_name), function_id, relation="checks")
    graph.graph["flag_order"] = order


def _index_celery_tasks(parsed_files):
    """Map each file to verified Celery task function names (`@shared_task`, verified `@task`/`@app.task`)."""
    known_files = {file_name for file_name, _tree in parsed_files}
    trees_by_file = dict(parsed_files)

    # Pass 1: collect direct Celery imports and local Celery(...) app instances per file.
    file_context = {}
    celery_app_exports = {}
    for file_name, tree in parsed_files:
        celery_modules = set()
        celery_classes = set()
        shared_task_names = set()
        verified_task_names = set()
        shadowed_names = set()
        app_names = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "celery":
                        celery_modules.add(alias.asname or "celery")
                    elif alias.name.startswith("celery.") and alias.asname is None:
                        celery_modules.add("celery")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module and (
                    node.module == "celery" or node.module.startswith("celery.")
                ):
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        if alias.name == "shared_task":
                            shared_task_names.add(local_name)
                        elif alias.name == "task":
                            verified_task_names.add(local_name)
                        elif alias.name == "Celery":
                            celery_classes.add(local_name)
                else:
                    for alias in node.names:
                        shadowed_names.add(alias.asname or alias.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Local helper definitions override any implicit unimported @shared_task.
                shadowed_names.add(node.name)

        for stmt in getattr(tree, "body", ()):
            targets = []
            value = None
            if isinstance(stmt, ast.Assign) and stmt.targets:
                targets = stmt.targets
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
                targets = [stmt.target]
                value = stmt.value
            if value is not None:
                is_celery_inst = False
                if isinstance(value, ast.Call):
                    func = value.func
                    if isinstance(func, ast.Name) and func.id in celery_classes:
                        is_celery_inst = True
                    elif (
                        isinstance(func, ast.Attribute)
                        and func.attr == "Celery"
                        and isinstance(func.value, ast.Name)
                        and func.value.id in celery_modules
                    ):
                        is_celery_inst = True
                for target in targets:
                    if isinstance(target, ast.Name):
                        if is_celery_inst:
                            app_names.add(target.id)
                        else:
                            shadowed_names.add(target.id)

        if "shared_task" not in shadowed_names:
            shared_task_names.add("shared_task")

        celery_app_exports[file_name] = app_names
        file_context[file_name] = (
            celery_modules,
            shared_task_names,
            verified_task_names,
            app_names,
        )

    # Pass 2: propagate imported Celery app instances (`from app import celery_app`) and index decorated tasks.
    tasks_by_file = {}
    for file_name, tree in parsed_files:
        celery_modules, shared_task_names, verified_task_names, local_apps = file_context[file_name]
        app_names = set(local_apps)
        for stmt in getattr(tree, "body", ()):
            if isinstance(stmt, ast.ImportFrom):
                mod_file = _resolve_import_from(file_name, stmt.module, stmt.level, known_files)
                if mod_file and mod_file in celery_app_exports:
                    exported_apps = celery_app_exports[mod_file]
                    for alias in stmt.names:
                        if alias.name in exported_apps:
                            app_names.add(alias.asname or alias.name)

        file_tasks = set()
        for node in getattr(trees_by_file[file_name], "body", ()):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                dec_expr = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(dec_expr, ast.Name):
                    if dec_expr.id in shared_task_names or dec_expr.id in verified_task_names:
                        file_tasks.add(node.name)
                        break
                elif isinstance(dec_expr, ast.Attribute) and isinstance(dec_expr.value, ast.Name):
                    base_name = dec_expr.value.id
                    if dec_expr.attr == "shared_task" and base_name in celery_modules:
                        file_tasks.add(node.name)
                        break
                    if dec_expr.attr == "task" and (
                        base_name in celery_modules or base_name in app_names
                    ):
                        file_tasks.add(node.name)
                        break
        tasks_by_file[file_name] = file_tasks
    return tasks_by_file


def _add_call_edges(
    graph, parsed_files, files, functions, module_scope_files=None, *, dep_ctx=None
):
    """Connect functions, class methods, and flagged module scopes to callees."""
    if dep_ctx is None:
        dep_ctx = _build_dependency_context(parsed_files, files)
    known_files = dep_ctx["known_files"]
    functions_by_file = dep_ctx["functions_by_file"]
    classes_by_file = dep_ctx["classes_by_file"]
    module_bindings_by_file = dep_ctx["module_bindings_by_file"]
    class_mro_index = dep_ctx.get("class_mro_index")
    orm_index = dep_ctx.get("orm_index")
    celery_tasks_by_file = _index_celery_tasks(parsed_files)
    flagged_modules = set(module_scope_files or ())

    def _record_edges(caller_id, visitor):
        for callee_id in visitor.calls:
            graph.add_edge(caller_id, callee_id, relation="calls")
        for async_id in visitor.async_dispatches:
            if not graph.has_edge(caller_id, async_id):
                graph.add_edge(caller_id, async_id, relation="dispatches_async")

    for file_name, tree in parsed_files:
        base_bindings = module_bindings_by_file[file_name]

        if file_name in flagged_modules:
            caller_id = _function_id(file_name, "<module>")
            mod_visitor = _CallVisitor(
                caller_id=caller_id,
                current_file=file_name,
                aliases=base_bindings.function_aliases,
                class_aliases=base_bindings.class_aliases,
                modules=base_bindings.module_aliases,
                functions_by_file=functions_by_file,
                classes_by_file=classes_by_file,
                celery_tasks_by_file=celery_tasks_by_file,
                known_files=known_files,
                base_bindings=base_bindings,
                class_mro_index=class_mro_index,
                orm_index=orm_index,
            )
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                mod_visitor.visit(stmt)
            _record_edges(caller_id, mod_visitor)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                caller_id = _function_id(file_name, node.name)
                visitor = _CallVisitor(
                    caller_id=caller_id,
                    current_file=file_name,
                    aliases=base_bindings.function_aliases,
                    class_aliases=base_bindings.class_aliases,
                    modules=base_bindings.module_aliases,
                    functions_by_file=functions_by_file,
                    classes_by_file=classes_by_file,
                    celery_tasks_by_file=celery_tasks_by_file,
                    known_files=known_files,
                    base_bindings=base_bindings,
                    class_mro_index=class_mro_index,
                    orm_index=orm_index,
                )
                visitor.visit(node)
                _record_edges(caller_id, visitor)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    caller_id = _function_id(file_name, qual_name)
                    method_kind = _classify_method_kind(item)
                    receiver_name, receiver_kind = _method_receiver(item, method_kind)
                    visitor = _CallVisitor(
                        caller_id=caller_id,
                        current_file=file_name,
                        aliases=base_bindings.function_aliases,
                        class_aliases=base_bindings.class_aliases,
                        modules=base_bindings.module_aliases,
                        functions_by_file=functions_by_file,
                        classes_by_file=classes_by_file,
                        current_class=node.name,
                        receiver_name=receiver_name,
                        receiver_kind=receiver_kind,
                        celery_tasks_by_file=celery_tasks_by_file,
                        known_files=known_files,
                        base_bindings=base_bindings,
                        class_mro_index=class_mro_index,
                        orm_index=orm_index,
                    )
                    visitor.visit(item)
                    _record_edges(caller_id, visitor)


def _method_receiver(fn_node, method_kind):
    if method_kind == "staticmethod":
        return None, None
    args = fn_node.args.posonlyargs + fn_node.args.args
    if not args:
        return None, None
    return args[0].arg, method_kind


def _find_shared_variables(parsed_files, module_scope_files=None, *, dep_ctx=None):
    """Return names used by at least two functions, methods, or flagged module scopes.

    Counts module variables, dictionary keys, class-scoped instance/class
    attributes (`ClassName.attr`), and statically resolved Django ORM models (`orm:<Model>`).
    """
    users = {}
    if dep_ctx is None:
        files = [file_name for file_name, _tree in parsed_files]
        dep_ctx = _build_dependency_context(parsed_files, files)
    known_files = dep_ctx["known_files"]
    functions_by_file = dep_ctx["functions_by_file"]
    classes_by_file = dep_ctx["classes_by_file"]
    module_bindings_by_file = dep_ctx["module_bindings_by_file"]
    orm_index = dep_ctx["orm_index"]
    orm_return_summaries = dep_ctx.get("orm_return_summaries", {})
    class_mro_index = dep_ctx.get("class_mro_index")
    flagged_modules = set(module_scope_files or ())

    module_dicts_by_file = {
        file_name: collect_module_dict_names(tree) for file_name, tree in parsed_files
    }
    self_dict_attrs = collect_class_self_dict_attrs(parsed_files, module_dicts_by_file)
    mod_var_aliases_by_file = {
        file_name: _collect_mod_var_dict_aliases(tree, file_name, known_files, module_dicts_by_file)
        for file_name, tree in parsed_files
    }

    for file_name, tree in parsed_files:
        module_names = _module_level_names(tree)
        module_dict_names = module_dicts_by_file.get(file_name, set())
        mod_var_aliases = mod_var_aliases_by_file.get(file_name, {})
        base_bindings = module_bindings_by_file[file_name]
        in_flag_file = _file_has_flag_check(tree)
        if file_name in flagged_modules:
            mod_collector = _NameUseCollector(
                module_names=module_names,
                class_aliases=base_bindings.class_aliases,
                file_name=file_name,
                fn_label="<module>",
                known_files=known_files,
                functions_by_file=functions_by_file,
                classes_by_file=classes_by_file,
                base_bindings=base_bindings,
                orm_index=orm_index,
                orm_return_summaries=orm_return_summaries,
                in_flag_scope=True,
                class_mro_index=class_mro_index,
                module_dict_names=module_dict_names,
                module_dicts_by_file=module_dicts_by_file,
                mod_var_aliases=mod_var_aliases,
                self_dict_attrs=self_dict_attrs,
            )
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                mod_collector.visit(stmt)
            for name in mod_collector.names:
                users.setdefault(name, []).append(
                    {"name": "<module>", "file": file_name}
                )
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                collector = _NameUseCollector(
                    module_names=module_names,
                    class_aliases=base_bindings.class_aliases,
                    file_name=file_name,
                    fn_label=node.name,
                    known_files=known_files,
                    functions_by_file=functions_by_file,
                    classes_by_file=classes_by_file,
                    base_bindings=base_bindings,
                    orm_index=orm_index,
                    orm_return_summaries=orm_return_summaries,
                    in_flag_scope=in_flag_file,
                    class_mro_index=class_mro_index,
                    module_dict_names=module_dict_names,
                    module_dicts_by_file=module_dicts_by_file,
                    mod_var_aliases=mod_var_aliases,
                    self_dict_attrs=self_dict_attrs,
                )
                collector.visit(node)
                for name in collector.names:
                    users.setdefault(name, []).append(
                        {"name": node.name, "file": file_name}
                    )
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    method_kind = _classify_method_kind(item)
                    receiver_name, _kind = _method_receiver(item, method_kind)
                    collector = _NameUseCollector(
                        module_names=module_names,
                        class_aliases=base_bindings.class_aliases,
                        current_class=node.name,
                        receiver_name=receiver_name,
                        file_name=file_name,
                        fn_label=qual_name,
                        known_files=known_files,
                        functions_by_file=functions_by_file,
                        classes_by_file=classes_by_file,
                        base_bindings=base_bindings,
                        orm_index=orm_index,
                        orm_return_summaries=orm_return_summaries,
                        in_flag_scope=in_flag_file,
                        class_mro_index=class_mro_index,
                        module_dict_names=module_dict_names,
                        module_dicts_by_file=module_dicts_by_file,
                        mod_var_aliases=mod_var_aliases,
                        self_dict_attrs=self_dict_attrs,
                    )
                    collector.visit(item)
                    for name in collector.names:
                        users.setdefault(name, []).append(
                            {"name": qual_name, "file": file_name}
                        )

    shared = []
    for name in sorted(users):
        functions = _unique_functions(users[name])
        if len(functions) < 2:
            continue
        shared.append({"name": name, "functions": functions})
    return shared


def _class_aliases(tree, file_name, known_files, classes_by_file):
    """Map local class names and unambiguous imported classes to (file_name, class_name)."""
    raw = _collect_raw_scope_bindings(
        tree.body, file_name, known_files, {}, classes_by_file, is_function_scope=False
    )
    finalized = _finalize_scope_bindings(raw)
    aliases = dict(finalized.class_aliases)
    for class_name in classes_by_file.get(file_name, {}):
        aliases[class_name] = (file_name, class_name)
    return aliases


def _function_aliases(tree, file_name, known_files, functions_by_file):
    """Map a local name to the unambiguous project function it refers to."""
    raw = _collect_raw_scope_bindings(
        tree.body, file_name, known_files, functions_by_file, {}, is_function_scope=False
    )
    finalized = _finalize_scope_bindings(raw)
    aliases = dict(finalized.function_aliases)
    for function_name in functions_by_file.get(file_name, set()):
        aliases[function_name] = (file_name, function_name)
    return aliases


def _module_aliases(tree, file_name, known_files):
    """Map `import orders`, `import pkg.orders`, or `from pkg import orders` to project files."""
    raw = _collect_raw_scope_bindings(
        tree.body, file_name, known_files, {}, {}, is_function_scope=False
    )
    return _finalize_scope_bindings(raw).module_aliases


def _resolve_import_from(file_name, module_name, level, known_files):
    parts = _resolve_base_parts(file_name, module_name, level)
    if parts is None or not parts:
        return None
    return _parts_to_file(parts, known_files)


def _resolve_base_parts(file_name, module_name, level):
    if level and level > 0:
        file_parts = file_name.split("/")[:-1]
        up = level - 1
        if up > len(file_parts):
            return None
        prefix = file_parts[: len(file_parts) - up] if up > 0 else file_parts
        mod_parts = module_name.split(".") if module_name else []
        return [*prefix, *mod_parts]
    if not module_name:
        return None
    return module_name.split(".")


def _parts_to_file(parts, known_files):
    joined = "/".join(parts)
    for candidate in (f"{joined}.py", f"{joined}/__init__.py"):
        if candidate in known_files:
            return candidate
    return None


def _module_to_file(module_name, known_files):
    return _parts_to_file(module_name.split("."), known_files)


def collect_unsupported_constructs(
    source_dir,
    *,
    parsed_project: ParsedProject | None = None,
    dependency_context: dict | None = None,
):
    """Report Python constructs not modeled statically (inheritance, super, dynamic dispatch, uncertain ORM models)."""
    source_dir = Path(source_dir)
    if parsed_project is not None:
        validate_parsed_project_root(parsed_project, source_dir)
        parsed = parsed_project.parsed_files
    else:
        parsed = _parse_python_files(source_dir, skip_syntax_errors=True)
    if dependency_context is not None:
        _validate_dependency_context_root(dependency_context, source_dir)
        dep_ctx = dependency_context
    else:
        dep_ctx = _build_dependency_context(parsed, [file_name for file_name, _tree in parsed])
    class_mro_index = dep_ctx.get("class_mro_index")
    constructs = []
    for file_name, tree in parsed:
        inherited = [
            node.name
            for node in tree.body
            if isinstance(node, ast.ClassDef)
            and any(
                not (isinstance(base, ast.Name) and base.id in {"object", "Exception"})
                for base in node.bases
            )
            and (
                class_mro_index is None
                or (file_name, node.name) in class_mro_index.unresolved_mro_classes
                or (file_name, node.name) in class_mro_index.has_super_classes
            )
        ]
        if inherited:
            constructs.append(
                f"{file_name}: class inheritance ({', '.join(inherited[:4])}) — unresolved bases/MRO or super()."
            )
        has_super = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "super"
            for node in ast.walk(tree)
        )
        if has_super:
            constructs.append(
                f"{file_name}: super() calls are not resolved statically."
            )
        has_dynamic = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"getattr", "eval", "exec", "__import__"}
            for node in ast.walk(tree)
        )
        if has_dynamic:
            constructs.append(
                f"{file_name}: dynamic dispatch/evaluation calls (getattr/eval/exec) cannot be resolved statically."
            )

        base_bindings = dep_ctx["module_bindings_by_file"][file_name]
        orm_index = dep_ctx["orm_index"]
        orm_return_summaries = dep_ctx.get("orm_return_summaries", {})
        module_names = _module_level_names(tree)
        in_flag_file = _file_has_flag_check(tree)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                collector = _NameUseCollector(
                    module_names=module_names,
                    class_aliases=base_bindings.class_aliases,
                    file_name=file_name,
                    fn_label=node.name,
                    known_files=dep_ctx["known_files"],
                    functions_by_file=dep_ctx["functions_by_file"],
                    classes_by_file=dep_ctx["classes_by_file"],
                    base_bindings=base_bindings,
                    orm_index=orm_index,
                    orm_return_summaries=orm_return_summaries,
                    in_flag_scope=in_flag_file,
                    class_mro_index=class_mro_index,
                )
                collector.visit(node)
                constructs.extend(collector.uncertain_orm)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    method_kind = _classify_method_kind(item)
                    receiver_name, _kind = _method_receiver(item, method_kind)
                    collector = _NameUseCollector(
                        module_names=module_names,
                        class_aliases=base_bindings.class_aliases,
                        current_class=node.name,
                        receiver_name=receiver_name,
                        file_name=file_name,
                        fn_label=qual_name,
                        known_files=dep_ctx["known_files"],
                        functions_by_file=dep_ctx["functions_by_file"],
                        classes_by_file=dep_ctx["classes_by_file"],
                        base_bindings=base_bindings,
                        orm_index=orm_index,
                        orm_return_summaries=orm_return_summaries,
                        in_flag_scope=in_flag_file,
                        class_mro_index=class_mro_index,
                    )
                    collector.visit(item)
                    constructs.extend(collector.uncertain_orm)
    return list(dict.fromkeys(constructs))


def _module_level_names(tree):
    names = set()
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id.isidentifier():
                names.add(target.id)
    return names


def _unique_functions(functions):
    seen = set()
    unique = []
    for function in sorted(functions, key=lambda item: (item["file"], item["name"])):
        key = (function["file"], function["name"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(function)
    return unique


def _flag_links(graph):
    order = graph.graph.get("flag_order", [])
    rank = {name: index for index, name in enumerate(order)}
    links = []
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") != "checks":
            continue
        links.append((graph.nodes[source]["label"], target))
    links.sort(key=lambda item: (rank.get(item[0], len(rank)), item[0], item[1]))
    return links


def _call_links(graph):
    links = []
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") == "calls":
            links.append((source, target))
    links.sort(
        key=lambda item: (
            graph.nodes[item[0]].get("file", ""),
            graph.nodes[item[0]]["label"],
            graph.nodes[item[1]]["label"],
            graph.nodes[item[1]].get("file", ""),
        )
    )
    return links


def _shared_block(shared_variables):
    lines = ["Shared Variables:", ""]
    if not shared_variables:
        lines.append("(none)")
        return "\n".join(lines)

    parts = []
    for variable in shared_variables:
        chunk = [variable["name"], "", "Functions:"]
        for function in variable["functions"]:
            chunk.append(function["name"])
        parts.append("\n".join(chunk))
    lines.append("\n\n".join(parts))
    return "\n".join(lines)


def _flag_id(flag_name):
    return f"flag:{flag_name}"


def _function_id(file_name, function_name):
    return f"function:{file_name}:{function_name}"


def _file_id(file_name):
    return f"file:{file_name}"


class _CallVisitor(ast.NodeVisitor):
    """Record project functions, class methods, and verified Celery task dispatches."""

    def __init__(
        self,
        caller_id,
        current_file,
        aliases,
        class_aliases,
        modules,
        functions_by_file,
        classes_by_file,
        current_class=None,
        receiver_name=None,
        receiver_kind=None,
        celery_tasks_by_file=None,
        known_files=None,
        base_bindings=None,
        class_mro_index=None,
        orm_index=None,
    ):
        self.caller_id = caller_id
        self.current_file = current_file
        self.aliases = dict(aliases)
        self.class_aliases = dict(class_aliases)
        self.modules = dict(modules)
        self.functions_by_file = functions_by_file
        self.classes_by_file = classes_by_file
        self.current_class = current_class
        self.receiver_name = receiver_name
        self.receiver_kind = receiver_kind
        self.celery_tasks_by_file = celery_tasks_by_file or {}
        self.known_files = set(known_files or functions_by_file.keys())
        self.base_bindings = base_bindings or ScopeBindings(
            function_aliases=self.aliases,
            class_aliases=self.class_aliases,
            module_aliases=self.modules,
        )
        self.class_mro_index = class_mro_index
        self.orm_index = orm_index
        self.local_instance_types = {}
        self._shadowed_params = set()
        self.calls = []
        self._seen = set()
        self.async_dispatches = []
        self._seen_async = set()
        self._depth = 0

    def visit_FunctionDef(self, node):
        self._walk_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._walk_function(node)

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            inferred = self._infer_class_ref(node.value)
            if inferred:
                self.local_instance_types[node.targets[0].id] = inferred
            else:
                self.local_instance_types.pop(node.targets[0].id, None)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name):
            inferred = self._infer_class_ref(node.value) or self._class_from_annotation(node.annotation)
            if inferred:
                self.local_instance_types[node.target.id] = inferred
        self.generic_visit(node)

    def visit_Call(self, node):
        callee_id = self._resolve(node.func)
        if callee_id and callee_id != self.caller_id and callee_id not in self._seen:
            self._seen.add(callee_id)
            self.calls.append(callee_id)
        else:
            async_callee_id = self._resolve_async_dispatch(node.func)
            if (
                async_callee_id
                and async_callee_id != self.caller_id
                and async_callee_id not in self._seen_async
            ):
                self._seen_async.add(async_callee_id)
                self.async_dispatches.append(async_callee_id)
        self.generic_visit(node)

    def _resolve_async_dispatch(self, func):
        if not isinstance(func, ast.Attribute) or func.attr not in {"delay", "apply_async"}:
            return None
        target_expr = func.value
        if isinstance(target_expr, ast.Name):
            if target_expr.id in self._shadowed_params:
                return None
            target = self.aliases.get(target_expr.id)
            if target and target[1] in self.celery_tasks_by_file.get(target[0], ()):
                return _function_id(target[0], target[1])
            return None
        if isinstance(target_expr, ast.Attribute):
            module_file = _resolve_module_expr(
                target_expr.value, self.modules, shadowed=self._shadowed_params
            )
            if module_file and target_expr.attr in self.celery_tasks_by_file.get(module_file, ()):
                return _function_id(module_file, target_expr.attr)
        return None

    def _walk_function(self, node):
        self._depth += 1
        if self._depth == 1:
            all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)
            self._shadowed_params = {arg.arg for arg in all_args}
            scoped = merge_function_scope_bindings(
                self.base_bindings,
                node.body,
                self.current_file,
                self.known_files,
                self.functions_by_file,
                self.classes_by_file,
                shadowed_params=self._shadowed_params,
            )
            prev = (self.aliases, self.class_aliases, self.modules, self._shadowed_params)
            self.aliases = scoped.function_aliases
            self.class_aliases = scoped.class_aliases
            self.modules = scoped.module_aliases
            self._shadowed_params = self._shadowed_params | set(scoped.assigned_non_imports)
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                if arg.arg != self.receiver_name and arg.annotation is not None:
                    inferred = self._class_from_annotation(arg.annotation)
                    if inferred:
                        self.local_instance_types[arg.arg] = inferred
            self.generic_visit(node)
            self.aliases, self.class_aliases, self.modules, self._shadowed_params = prev
        self._depth -= 1

    def _class_from_annotation(self, ann):
        if isinstance(ann, ast.Name):
            return self.class_aliases.get(ann.id)
        if isinstance(ann, ast.Attribute):
            mod_file = _resolve_module_expr(ann.value, self.modules, shadowed=self._shadowed_params)
            if mod_file and ann.attr in self.classes_by_file.get(mod_file, {}):
                return (mod_file, ann.attr)
        return None

    def _infer_class_ref(self, expr):
        if not isinstance(expr, ast.Call):
            return None
        if isinstance(expr.func, ast.Name):
            return self.class_aliases.get(expr.func.id)
        if isinstance(expr.func, ast.Attribute):
            mod_file = _resolve_module_expr(
                expr.func.value, self.modules, shadowed=self._shadowed_params
            )
            if mod_file and expr.func.attr in self.classes_by_file.get(mod_file, {}):
                return (mod_file, expr.func.attr)
        return None

    def _resolve(self, func):
        if isinstance(func, ast.Name):
            target = self.aliases.get(func.id)
            if target:
                return _function_id(target[0], target[1])
            return None
        if isinstance(func, ast.Attribute):
            # mod.ClassName.method() or pkg.submod.ClassName.method()
            if isinstance(func.value, ast.Attribute):
                mod_file = _resolve_module_expr(
                    func.value.value, self.modules, shadowed=self._shadowed_params
                )
                cls_name = func.value.attr
                if mod_file and cls_name in self.classes_by_file.get(mod_file, {}):
                    res = _resolve_class_method(
                        (mod_file, cls_name),
                        func.attr,
                        self.classes_by_file,
                        class_mro_index=self.class_mro_index,
                    )
                    if res is not None:
                        return _function_id(res[0], f"{res[1]}.{res[2]}")
                if self.orm_index is not None:
                    mgr_match = _resolve_model_manager_method(
                        func,
                        bindings=self.base_bindings,
                        classes_by_file=self.classes_by_file,
                        orm_index=self.orm_index,
                        class_mro_index=self.class_mro_index,
                        shadowed=self._shadowed_params,
                    )
                    if mgr_match is not None:
                        return mgr_match[3]

            if isinstance(func.value, ast.Name):
                base = func.value.id
                # self.method() or cls.method()
                if self.current_class and base == self.receiver_name:
                    res = _resolve_class_method(
                        (self.current_file, self.current_class),
                        func.attr,
                        self.classes_by_file,
                        class_mro_index=self.class_mro_index,
                    )
                    if res is not None:
                        return _function_id(res[0], f"{res[1]}.{res[2]}")
                    return None
                # ClassName.method()
                cls_ref = self.class_aliases.get(base)
                if cls_ref:
                    res = _resolve_class_method(
                        cls_ref,
                        func.attr,
                        self.classes_by_file,
                        class_mro_index=self.class_mro_index,
                    )
                    if res is not None:
                        return _function_id(res[0], f"{res[1]}.{res[2]}")
                    return None
                # local_instance.method()
                inst_ref = self.local_instance_types.get(base)
                if inst_ref:
                    res = _resolve_class_method(
                        inst_ref,
                        func.attr,
                        self.classes_by_file,
                        class_mro_index=self.class_mro_index,
                    )
                    if res is not None:
                        return _function_id(res[0], f"{res[1]}.{res[2]}")
                    return None

            # module.func() or pkg.submod.func()
            module_file = _resolve_module_expr(
                func.value, self.modules, shadowed=self._shadowed_params
            )
            known = self.functions_by_file.get(module_file, set())
            if module_file and func.attr in known:
                return _function_id(module_file, func.attr)

            # Worker().method() or ph.Worker().method()
            cls_ref = self._infer_class_ref(func.value)
            if cls_ref is not None:
                res = _resolve_class_method(
                    cls_ref,
                    func.attr,
                    self.classes_by_file,
                    class_mro_index=self.class_mro_index,
                )
                if res is not None:
                    return _function_id(res[0], f"{res[1]}.{res[2]}")
        return None


class _NameUseCollector(ast.NodeVisitor):
    """Collect module variables, dict fields, class-scoped attributes, and Django ORM model accesses."""

    def __init__(
        self,
        module_names,
        class_aliases=None,
        current_class=None,
        receiver_name=None,
        *,
        file_name="",
        fn_label="",
        known_files=None,
        functions_by_file=None,
        classes_by_file=None,
        base_bindings=None,
        orm_index=None,
        orm_return_summaries=None,
        in_flag_scope=False,
        class_mro_index=None,
        module_dict_names=None,
        module_dicts_by_file=None,
        mod_var_aliases=None,
        self_dict_attrs=None,
    ):
        self.module_names = module_names
        self.class_aliases = dict(class_aliases or {})
        self.current_class = current_class
        self.receiver_name = receiver_name
        self.file_name = file_name
        self.fn_label = fn_label
        self.known_files = set(known_files or ())
        self.functions_by_file = functions_by_file or {}
        self.classes_by_file = classes_by_file or {}
        self.base_bindings = base_bindings or ScopeBindings(
            function_aliases={},
            class_aliases=self.class_aliases,
            module_aliases={},
        )
        self.bindings = self.base_bindings
        self.orm_index = orm_index or DjangoModelIndex({}, {}, {}, False)
        self.orm_return_summaries = orm_return_summaries or {}
        self.in_flag_scope = in_flag_scope
        self.class_mro_index = class_mro_index
        self.module_dict_names = set(module_dict_names or ())
        self.module_dicts_by_file = module_dicts_by_file or {}
        self.mod_var_aliases = dict(mod_var_aliases or {})
        self.self_dict_attrs = set(self_dict_attrs or ())
        self.local_confirmed_dicts = set()
        self.local_instance_types = {}
        self.local_orm_instances = {}
        self.local_querysets = {}
        self.local_active_user_models = set()
        self.local_drf_serializers = set()
        self._shadowed_params = set()
        self.names = set()
        self.uncertain_orm = []
        self._depth = 0
        self._call_func_ids = set()
        self._consumed_orm_calls = set()
        self._consumed_orm_attrs = set()

    def visit_FunctionDef(self, node):
        self._walk_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._walk_function(node)

    def visit_Name(self, node):
        if node.id in self.module_names:
            self.names.add(node.id)
        self.generic_visit(node)

    def visit_Subscript(self, node):
        key = _string_constant(node.slice)
        if key:
            self.names.add(key)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if (
            id(node) not in self._call_func_ids
            and id(node) not in self._consumed_orm_attrs
            and isinstance(node.value, ast.Name)
        ):
            base = node.value.id
            if self.current_class and base == self.receiver_name:
                self.names.add(f"{self.current_class}.{node.attr}")
            elif base in self.local_instance_types:
                _cls_file, cls_name = self.local_instance_types[base]
                self.names.add(f"{cls_name}.{node.attr}")
        self.generic_visit(node)

    def _classify_orm(self, node):
        if id(node) in self._consumed_orm_calls:
            return None
        current_class_ref = (
            (self.file_name, self.current_class)
            if (self.current_class and self.file_name)
            else None
        )
        orm_res = classify_orm_call(
            node,
            bindings=self.bindings,
            classes_by_file=self.classes_by_file,
            orm_index=self.orm_index,
            local_orm_instances=self.local_orm_instances,
            local_querysets=self.local_querysets,
            local_active_user_models=self.local_active_user_models,
            local_drf_serializers=self.local_drf_serializers,
            local_instance_types=self.local_instance_types,
            current_class_ref=current_class_ref,
            receiver_name=self.receiver_name,
            shadowed=self._shadowed_params,
            file_name=self.file_name,
            fn_label=self.fn_label,
            in_flag_scope=self.in_flag_scope,
            orm_return_summaries=self.orm_return_summaries,
            functions_by_file=self.functions_by_file,
            class_mro_index=self.class_mro_index,
        )
        if orm_res is not None:
            self._consumed_orm_calls.update(orm_res.consumed_call_ids)
            self._consumed_orm_attrs.update(orm_res.consumed_attr_ids)
        return orm_res

    def _resolve_relation_attr(self, attr_node):
        if not isinstance(attr_node, ast.Attribute):
            return None
        current_class_ref = (
            (self.file_name, self.current_class)
            if (self.current_class and self.file_name)
            else None
        )
        rel_res = _resolve_orm_expr_target(
            attr_node,
            bindings=self.bindings,
            classes_by_file=self.classes_by_file,
            orm_index=self.orm_index,
            local_orm_instances=self.local_orm_instances,
            local_querysets=self.local_querysets,
            local_active_user_models=self.local_active_user_models,
            current_class_ref=current_class_ref,
            receiver_name=self.receiver_name,
            shadowed=self._shadowed_params,
            file_name=self.file_name,
            fn_label=self.fn_label,
        )
        if rel_res is not None and rel_res.status == "resolved":
            self._consumed_orm_calls.update(rel_res.consumed_call_ids)
            self._consumed_orm_attrs.update(rel_res.consumed_attr_ids)
            return rel_res
        return None

    def visit_Call(self, node):
        self._call_func_ids.add(id(node.func))
        orm_res = self._classify_orm(node)
        if orm_res is not None:
            if orm_res.kind == "resolved" and orm_res.orm_symbol:
                self.names.add(orm_res.orm_symbol)
                if orm_res.uncertainty_note:
                    self.uncertain_orm.append(orm_res.uncertainty_note)
            elif orm_res.kind == "uncertain" and orm_res.reason:
                self.uncertain_orm.append(orm_res.reason)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
        ):
            key = _string_constant(node.args[0])
            if key:
                self.names.add(key)
        elif (
            orm_res is None
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "update"
            and self._is_confirmed_dict_receiver(node.func.value)
        ):
            for key, _ln, _val in extract_dict_update_items(node):
                self.names.add(key)
        self.generic_visit(node)

    def _is_confirmed_dict_receiver(self, expr):
        if isinstance(expr, ast.Dict):
            return True
        if isinstance(expr, ast.Name):
            if expr.id in self.local_confirmed_dicts:
                return True
            if expr.id in self._shadowed_params:
                return False
            if expr.id in self.module_dict_names:
                return True
            alias = self.mod_var_aliases.get(expr.id)
            if alias and alias[1] in self.module_dicts_by_file.get(alias[0], set()):
                return True
            return False
        if isinstance(expr, ast.Attribute):
            mod_file = _resolve_module_expr(
                expr.value, self.bindings.module_aliases, shadowed=self._shadowed_params
            )
            if mod_file and expr.attr in self.module_dicts_by_file.get(mod_file, set()):
                return True
            if (
                self.current_class
                and self.receiver_name
                and isinstance(expr.value, ast.Name)
                and expr.value.id == self.receiver_name
                and (self.file_name, self.current_class, expr.attr) in self.self_dict_attrs
            ):
                return True
        return False

    def _apply_return_slot(self, target_name, slot):
        if slot is None:
            return
        self.local_drf_serializers.discard(target_name)
        if slot.kind == "instance":
            self.local_orm_instances[target_name] = slot.orm_symbol
            if slot.class_ref is not None:
                self.local_instance_types[target_name] = slot.class_ref
        elif slot.kind == "queryset":
            self.local_querysets[target_name] = slot.orm_symbol

    def _lookup_return_summary(self, call_node):
        if not self.orm_return_summaries or not isinstance(call_node, ast.Call):
            return None
        callee_id = _resolve_project_callable(
            call_node.func,
            current_file=self.file_name,
            bindings=self.bindings,
            functions_by_file=self.functions_by_file,
            classes_by_file=self.classes_by_file,
            current_class=self.current_class,
            receiver_name=self.receiver_name,
            local_instance_types=self.local_instance_types,
            shadowed=self._shadowed_params,
            orm_index=self.orm_index,
            class_mro_index=self.class_mro_index,
        )
        return self.orm_return_summaries.get(callee_id) if callee_id else None

    def visit_Assign(self, node):
        orm_res = None
        if isinstance(node.value, ast.Call):
            orm_res = self._classify_orm(node.value)
            if orm_res is not None:
                self._consumed_orm_calls.add(id(node.value))
                if orm_res.kind == "resolved" and orm_res.orm_symbol:
                    self.names.add(orm_res.orm_symbol)
                    if orm_res.uncertainty_note:
                        self.uncertain_orm.append(orm_res.uncertainty_note)
                elif orm_res.kind == "uncertain" and orm_res.reason:
                    self.uncertain_orm.append(orm_res.reason)

        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            prev_ret_summary = (
                self._lookup_return_summary(node.value)
                if orm_res is None and isinstance(node.value, ast.Call)
                else None
            )
            rel_assign_res = (
                self._resolve_relation_attr(node.value)
                if orm_res is None and prev_ret_summary is None and isinstance(node.value, ast.Attribute)
                else None
            )
            self.local_instance_types.pop(target_name, None)
            self.local_orm_instances.pop(target_name, None)
            self.local_querysets.pop(target_name, None)
            self.local_active_user_models.discard(target_name)
            if is_dict_init_expr(node.value, shadowed=self._shadowed_params) or (
                orm_res is None and self._is_confirmed_dict_receiver(node.value)
            ) or (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "copy"
                and self._is_confirmed_dict_receiver(node.value.func.value)
            ):
                self.local_confirmed_dicts.add(target_name)
            else:
                self.local_confirmed_dicts.discard(target_name)
            is_gum = isinstance(node.value, ast.Call) and _is_get_user_model_call(
                node.value, self.bindings, shadowed=self._shadowed_params
            )
            if is_gum:
                self.local_active_user_models.add(target_name)
            if isinstance(node.value, ast.Call) and _is_verified_drf_ctor_or_getter(
                node.value,
                self.bindings,
                self.orm_index,
                self.file_name,
                receiver_name=self.receiver_name,
                shadowed=self._shadowed_params,
            ):
                self.local_drf_serializers.add(target_name)
            elif (
                (orm_res is not None and (
                    orm_res.returns_instance_symbol
                    or orm_res.returns_instance_class
                    or orm_res.returns_queryset_symbol
                ))
                or (
                    prev_ret_summary is not None and prev_ret_summary.direct is not None
                )
                or (
                    rel_assign_res is not None and rel_assign_res.orm_symbol
                )
                or (
                    isinstance(node.value, ast.Call)
                    and (
                        self._infer_call_class_ref(node.value.func) in self.orm_index.model_symbols
                        or (
                            isinstance(node.value.func, ast.Name)
                            and node.value.func.id in self.bindings.external_models
                        )
                    )
                )
            ):
                self.local_drf_serializers.discard(target_name)
            if orm_res is not None:
                if orm_res.returns_instance_symbol:
                    self.local_orm_instances[target_name] = orm_res.returns_instance_symbol
                if orm_res.returns_instance_class:
                    self.local_instance_types[target_name] = orm_res.returns_instance_class
                if orm_res.returns_queryset_symbol:
                    self.local_querysets[target_name] = orm_res.returns_queryset_symbol
            elif prev_ret_summary is not None and prev_ret_summary.direct is not None and not is_gum:
                self._apply_return_slot(target_name, prev_ret_summary.direct)
            elif rel_assign_res is not None and rel_assign_res.orm_symbol:
                if rel_assign_res.kind == "instance":
                    self.local_orm_instances[target_name] = rel_assign_res.orm_symbol
                    if rel_assign_res.class_ref is not None:
                        self.local_instance_types[target_name] = rel_assign_res.class_ref
                elif rel_assign_res.kind == "queryset":
                    self.local_querysets[target_name] = rel_assign_res.orm_symbol
            elif isinstance(node.value, ast.Call):
                cls_ref = self._infer_call_class_ref(node.value.func)
                if cls_ref:
                    self.local_instance_types[target_name] = cls_ref
                    if cls_ref in self.orm_index.model_symbols:
                        self.local_orm_instances[target_name] = self.orm_index.model_symbols[cls_ref]
                elif isinstance(node.value.func, ast.Name) and node.value.func.id in self.bindings.external_models:
                    self.local_orm_instances[target_name] = self.bindings.external_models[node.value.func.id]
        elif (
            len(node.targets) == 1
            and isinstance(node.targets[0], (ast.Tuple, ast.List))
            and node.targets[0].elts
        ):
            ret_summary = (
                self._lookup_return_summary(node.value)
                if orm_res is None and isinstance(node.value, ast.Call)
                else None
            )
            elts = node.targets[0].elts
            for elt in elts:
                if isinstance(elt, ast.Name):
                    self.local_instance_types.pop(elt.id, None)
                    self.local_orm_instances.pop(elt.id, None)
                    self.local_querysets.pop(elt.id, None)
                    self.local_active_user_models.discard(elt.id)
            if (
                isinstance(elts[0], ast.Name)
                and orm_res is not None
                and orm_res.returns_tuple_symbol
            ):
                self.local_orm_instances[elts[0].id] = orm_res.returns_tuple_symbol
            elif (
                ret_summary is not None
                and ret_summary.tuple_slots
                and not any(isinstance(e, ast.Starred) for e in elts)
            ):
                for idx, elt in enumerate(elts):
                    if isinstance(elt, ast.Name):
                        slot = ret_summary.tuple_slots.get(idx)
                        if slot is not None:
                            self._apply_return_slot(elt.id, slot)

        if isinstance(node.value, ast.Dict):
            for key in node.value.keys:
                text = _string_constant(key)
                if text:
                    self.names.add(text)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        orm_res = None
        if isinstance(node.value, ast.Call):
            orm_res = self._classify_orm(node.value)
            if orm_res is not None:
                self._consumed_orm_calls.add(id(node.value))
                if orm_res.kind == "resolved" and orm_res.orm_symbol:
                    self.names.add(orm_res.orm_symbol)
                    if orm_res.uncertainty_note:
                        self.uncertain_orm.append(orm_res.uncertainty_note)
                elif orm_res.kind == "uncertain" and orm_res.reason:
                    self.uncertain_orm.append(orm_res.reason)
        if isinstance(node.target, ast.Name):
            target_name = node.target.id
            ann_ret_summary = (
                self._lookup_return_summary(node.value)
                if orm_res is None and isinstance(node.value, ast.Call)
                else None
            )
            ann_rel_res = (
                self._resolve_relation_attr(node.value)
                if orm_res is None and ann_ret_summary is None and isinstance(node.value, ast.Attribute)
                else None
            )
            self.local_instance_types.pop(target_name, None)
            self.local_orm_instances.pop(target_name, None)
            self.local_querysets.pop(target_name, None)
            self.local_active_user_models.discard(target_name)
            if (
                is_dict_annotation(node.annotation)
                and (node.value is None or is_dict_init_expr(node.value, shadowed=self._shadowed_params) or self._is_confirmed_dict_receiver(node.value))
            ) or (node.value is not None and (is_dict_init_expr(node.value, shadowed=self._shadowed_params) or (orm_res is None and self._is_confirmed_dict_receiver(node.value)))):
                self.local_confirmed_dicts.add(target_name)
            else:
                self.local_confirmed_dicts.discard(target_name)
            is_gum = isinstance(node.value, ast.Call) and _is_get_user_model_call(
                node.value, self.bindings, shadowed=self._shadowed_params
            )
            if is_gum:
                self.local_active_user_models.add(target_name)
            if _is_verified_drf_ctor_or_getter(
                node.value,
                self.bindings,
                self.orm_index,
                self.file_name,
                receiver_name=self.receiver_name,
                shadowed=self._shadowed_params,
            ) or _resolve_drf_serializer_annotation(
                node.annotation, self.bindings, self.orm_index, shadowed=self._shadowed_params
            ):
                self.local_drf_serializers.add(target_name)
            elif (
                (
                    orm_res is not None and (
                        orm_res.returns_instance_symbol
                        or orm_res.returns_instance_class
                        or orm_res.returns_queryset_symbol
                    )
                )
                or (ann_ret_summary is not None and ann_ret_summary.direct is not None)
                or (ann_rel_res is not None and ann_rel_res.orm_symbol)
            ):
                self.local_drf_serializers.discard(target_name)
            orm_sym, ann_cls_ref = _resolve_orm_model_expr(
                node.annotation,
                self.bindings,
                self.classes_by_file,
                self.orm_index,
                shadowed=self._shadowed_params,
            )
            if orm_res is not None:
                if orm_res.returns_instance_symbol:
                    self.local_orm_instances[target_name] = orm_res.returns_instance_symbol
                if orm_res.returns_instance_class:
                    self.local_instance_types[target_name] = orm_res.returns_instance_class
                if orm_res.returns_queryset_symbol:
                    self.local_querysets[target_name] = orm_res.returns_queryset_symbol
            elif ann_ret_summary is not None and ann_ret_summary.direct is not None and not is_gum:
                self._apply_return_slot(target_name, ann_ret_summary.direct)
            elif ann_rel_res is not None and ann_rel_res.orm_symbol:
                if ann_rel_res.kind == "instance":
                    self.local_orm_instances[target_name] = ann_rel_res.orm_symbol
                    if ann_rel_res.class_ref is not None:
                        self.local_instance_types[target_name] = ann_rel_res.class_ref
                elif ann_rel_res.kind == "queryset":
                    self.local_querysets[target_name] = ann_rel_res.orm_symbol
            elif isinstance(node.value, ast.Call):
                cls_ref = self._infer_call_class_ref(node.value.func) or ann_cls_ref
                if cls_ref:
                    self.local_instance_types[target_name] = cls_ref
                    if cls_ref in self.orm_index.model_symbols:
                        self.local_orm_instances[target_name] = self.orm_index.model_symbols[cls_ref]
                elif orm_sym:
                    self.local_orm_instances[target_name] = orm_sym
            elif ann_cls_ref or orm_sym:
                if ann_cls_ref:
                    self.local_instance_types[target_name] = ann_cls_ref
                if orm_sym:
                    self.local_orm_instances[target_name] = orm_sym
        self.generic_visit(node)

    def _infer_call_class_ref(self, func):
        if isinstance(func, ast.Name):
            return self.bindings.class_aliases.get(func.id)
        if isinstance(func, ast.Attribute):
            mod_file = _resolve_module_expr(
                func.value, self.bindings.module_aliases, shadowed=self._shadowed_params
            )
            if mod_file and func.attr in self.classes_by_file.get(mod_file, {}):
                return (mod_file, func.attr)
        return None

    def _walk_function(self, node):
        self._depth += 1
        if self._depth == 1:
            all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)
            param_shadow = {arg.arg for arg in all_args}
            scoped = merge_function_scope_bindings(
                self.base_bindings,
                node.body,
                self.file_name,
                self.known_files,
                self.functions_by_file,
                self.classes_by_file,
                shadowed_params=param_shadow,
            )
            shadowed = param_shadow | set(scoped.assigned_non_imports)
            prev_bindings = self.bindings
            prev_shadowed = self._shadowed_params
            prev_drf = self.local_drf_serializers
            prev_active_user = self.local_active_user_models
            prev_dicts = self.local_confirmed_dicts
            prev_aliases = dict(self.mod_var_aliases)
            self.bindings = scoped
            self.class_aliases = dict(scoped.class_aliases)
            self._shadowed_params = shadowed
            self.local_active_user_models = set()
            self.local_confirmed_dicts = set()
            for arg in all_args:
                if arg.annotation is not None and is_dict_annotation(arg.annotation):
                    self.local_confirmed_dicts.add(arg.arg)
            for fn_stmt in node.body:
                if isinstance(fn_stmt, ast.ImportFrom):
                    owner_file = _resolve_import_from(self.file_name, fn_stmt.module, fn_stmt.level, self.known_files)
                    if owner_file is not None:
                        owner_dicts = self.module_dicts_by_file.get(owner_file, set())
                        for alias in fn_stmt.names:
                            if alias.name in owner_dicts:
                                local_name = alias.asname or alias.name
                                if local_name not in param_shadow and local_name not in scoped.assigned_non_imports:
                                    self.mod_var_aliases[local_name] = (owner_file, alias.name)
            self.local_drf_serializers = _collect_fn_drf_serializer_vars(
                node,
                bindings=scoped,
                orm_index=self.orm_index,
                file_name=self.file_name,
                receiver_name=self.receiver_name,
                shadowed=shadowed,
            )
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                if arg.arg != self.receiver_name and arg.annotation is not None:
                    orm_sym, cls_ref = _resolve_orm_model_expr(
                        arg.annotation,
                        scoped,
                        self.classes_by_file,
                        self.orm_index,
                    )
                    if cls_ref is not None:
                        self.local_instance_types[arg.arg] = cls_ref
                    if orm_sym is not None and (
                        cls_ref is None or cls_ref in self.orm_index.model_symbols
                    ):
                        self.local_orm_instances[arg.arg] = orm_sym
            self.generic_visit(node)
            self.bindings = prev_bindings
            self.class_aliases = dict(prev_bindings.class_aliases)
            self._shadowed_params = prev_shadowed
            self.local_drf_serializers = prev_drf
            self.local_active_user_models = prev_active_user
            self.local_confirmed_dicts = prev_dicts
            self.mod_var_aliases = prev_aliases
        self._depth -= 1


def _string_constant(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        if node.value.isidentifier():
            return node.value
    return None


_DICT_TYPE_NAMES = frozenset({"dict", "Dict", "defaultdict", "OrderedDict"})


def is_dict_annotation(ann):
    """Return True when `ann` explicitly annotates a concrete Python dictionary type."""
    if isinstance(ann, ast.Name):
        return ann.id in _DICT_TYPE_NAMES
    if isinstance(ann, ast.Attribute):
        return ann.attr in _DICT_TYPE_NAMES
    if isinstance(ann, ast.Subscript):
        return is_dict_annotation(ann.value)
    return False


def is_dict_init_expr(expr, shadowed=()):
    """Return True when `expr` is statically known to construct a dictionary object."""
    if isinstance(expr, ast.Dict):
        return True
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name) and func.id not in shadowed and func.id in _DICT_TYPE_NAMES:
            return True
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "fromkeys"
            and isinstance(func.value, ast.Name)
            and func.value.id == "dict"
            and "dict" not in shadowed
        ):
            return True
    return False


def collect_module_dict_names(tree):
    """Collect module-level symbols statically initialized or annotated as dictionaries."""
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            is_dict = is_dict_init_expr(node.value) or (
                isinstance(node.value, ast.Name) and node.value.id in names
            )
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isidentifier():
                    if is_dict:
                        names.add(target.id)
                    else:
                        names.discard(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id.isidentifier():
            is_dict = (
                is_dict_annotation(node.annotation)
                and (node.value is None or is_dict_init_expr(node.value) or (isinstance(node.value, ast.Name) and node.value.id in names))
            ) or (
                node.value is not None
                and (is_dict_init_expr(node.value) or (isinstance(node.value, ast.Name) and node.value.id in names))
            )
            if is_dict:
                names.add(node.target.id)
            else:
                names.discard(node.target.id)
    return names


def _collect_mod_var_dict_aliases(tree, file_name, known_files, module_dicts_by_file):
    aliases = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        owner_file = _resolve_import_from(file_name, node.module, node.level, known_files)
        if owner_file is None:
            continue
        owner_dicts = module_dicts_by_file.get(owner_file, set())
        for alias in node.names:
            if alias.name in owner_dicts:
                aliases[alias.asname or alias.name] = (owner_file, alias.name)
    return aliases


def collect_class_self_dict_attrs(parsed_files, module_dicts_by_file=None):
    """Collect `(file_name, class_name, attr_name)` initialized as dictionaries on self/cls."""
    attrs = set()
    mod_dicts = module_dicts_by_file or {}
    for file_name, tree in parsed_files:
        file_mod_dicts = mod_dicts.get(file_name, set())
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for item in node.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                kind = _classify_method_kind(item)
                recv, _ = _method_receiver(item, kind)
                if not recv:
                    continue
                for sub in ast.walk(item):
                    if isinstance(sub, ast.Assign) and (
                        is_dict_init_expr(sub.value)
                        or (isinstance(sub.value, ast.Name) and sub.value.id in file_mod_dicts)
                    ):
                        for t in sub.targets:
                            if (
                                isinstance(t, ast.Attribute)
                                and isinstance(t.value, ast.Name)
                                and t.value.id == recv
                            ):
                                attrs.add((file_name, node.name, t.attr))
                    elif (
                        isinstance(sub, ast.AnnAssign)
                        and isinstance(sub.target, ast.Attribute)
                        and isinstance(sub.target.value, ast.Name)
                        and sub.target.value.id == recv
                        and is_dict_annotation(sub.annotation)
                    ):
                        attrs.add((file_name, node.name, sub.target.attr))
    return attrs


def extract_dict_update_items(call_node):
    """Extract conservative `(key, line_number, value_node)` tuples from literal `dict.update(...)` calls."""
    if not isinstance(call_node, ast.Call):
        return []
    if not (isinstance(call_node.func, ast.Attribute) and call_node.func.attr == "update"):
        return []
    if len(call_node.args) > 1:
        return []
    items = []
    if len(call_node.args) == 1:
        arg0 = call_node.args[0]
        if isinstance(arg0, ast.Dict):
            for k_node, v_node in zip(arg0.keys, arg0.values):
                if k_node is None:
                    continue
                key = _string_constant(k_node)
                if key:
                    items.append((key, getattr(k_node, "lineno", call_node.lineno), v_node))
        elif isinstance(arg0, (ast.List, ast.Tuple)):
            for elt in arg0.elts:
                if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                    key = _string_constant(elt.elts[0])
                    if key:
                        items.append((key, getattr(elt, "lineno", call_node.lineno), elt.elts[1]))
    for kw in call_node.keywords:
        if kw.arg is not None and kw.arg.isidentifier():
            items.append((kw.arg, getattr(kw, "lineno", call_node.lineno), kw.value))
    return items
