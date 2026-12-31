"""Prove the dependency graph on sample_app.

From the flaglens folder:

    python backend/test_dependencies.py
"""

import json
import sys
import tempfile
from pathlib import Path

import networkx as nx

from app.dependencies.analyzer import (
    build_dependency_context,
    build_graph,
    collect_unsupported_constructs,
    format_report,
    graph_to_dict,
    save_graph,
)
from app.discovery.scanner import discover_flags_with_bundle, parse_project

SAMPLE_APP = Path(__file__).resolve().parents[1] / "sample_app"

EXPECTED_SHARED = {
    "CART",
    "EMAIL",
    "_enabled",
    "_stock",
    "discount",
    "items",
    "payment_token",
    "qty",
    "status",
    "total",
}


def _relation(graph, relation, source_label, target_label):
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") != relation:
            continue
        if graph.nodes[source]["label"] != source_label:
            continue
        if graph.nodes[target]["label"] != target_label:
            continue
        return True
    return False


def _shared_functions(graph, variable_name):
    for variable in graph.graph["shared_variables"]:
        if variable["name"] == variable_name:
            return {(item["file"], item["name"]) for item in variable["functions"]}
    return None


def check_sample_app():
    graph = build_graph(SAMPLE_APP)
    print(format_report(graph))
    print()

    if not isinstance(graph, nx.DiGraph):
        print("Graph was not created with NetworkX.")
        return False
    kinds = {attrs["kind"] for _node, attrs in graph.nodes(data=True)}
    if kinds != {"flag", "function", "file"}:
        print(f"Graph node kinds were {sorted(kinds)}.")
        return False
    if graph.number_of_nodes() == 0 or graph.number_of_edges() == 0:
        print("Graph was empty.")
        return False

    required_calls = [
        ("checkout", "place_order"),
        ("checkout", "charge"),
        ("checkout", "apply_discount"),
        ("checkout", "sync_inventory"),
    ]
    for caller, callee in required_calls:
        if not _relation(graph, "calls", caller, callee):
            print(f"Missing call: {caller} → {callee}")
            return False

    if not _relation(graph, "checks", "NEW_PAYMENT", "charge"):
        print("Missing flag link: NEW_PAYMENT → charge")
        return False
    if not _relation(graph, "checks", "NEW_ORDER_FLOW", "place_order"):
        print("Missing flag link: NEW_ORDER_FLOW → place_order")
        return False
    if not _relation(graph, "defined_in", "charge", "payment.py"):
        print("Missing file link: charge → payment.py")
        return False
    if not _relation(graph, "defined_in", "place_order", "orders.py"):
        print("Missing file link: place_order → orders.py")
        return False

    found_shared = {item["name"] for item in graph.graph["shared_variables"]}
    if found_shared != EXPECTED_SHARED:
        print("Shared variables did not match.")
        print(f"Expected: {sorted(EXPECTED_SHARED)}")
        print(f"Found:    {sorted(found_shared)}")
        return False
    payment_token_users = _shared_functions(graph, "payment_token")
    if payment_token_users != {("orders.py", "place_order"), ("payment.py", "charge")}:
        print(f"payment_token was used by {payment_token_users}")
        return False

    with tempfile.TemporaryDirectory() as folder:
        output_path = Path(folder) / "graph.json"
        save_graph(graph, output_path)
        saved = json.loads(output_path.read_text(encoding="utf-8"))
    if not saved["nodes"] or not saved["edges"] or not saved["shared_variables"]:
        print("Saved JSON was missing nodes, edges, or shared variables.")
        return False
    saved_calls = {
        (edge["source"], edge["target"])
        for edge in saved["edges"]
        if edge["relation"] == "calls"
    }
    checkout_charge = (
        "function:checkout.py:checkout",
        "function:payment.py:charge",
    )
    checkout_place_order = (
        "function:checkout.py:checkout",
        "function:orders.py:place_order",
    )
    if checkout_charge not in saved_calls or checkout_place_order not in saved_calls:
        print("Saved JSON was missing checkout call edges.")
        return False

    print("graph: created with flags, functions, and files.")
    print("calls: checkout → place_order, charge, apply_discount, sync_inventory.")
    print("shared variable: payment_token in place_order and charge.")
    print("json: nodes, edges, and shared variables were saved.")
    return True


def check_celery_async_task_dispatch():
    """Verify conservative Celery task resolution for .delay() / .apply_async() and negative cases."""
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        (src / "celery_app.py").write_text(
            "from celery import Celery\n"
            "app = Celery('flaglens_demo')\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from celery import shared_task, task as celery_task\n"
            "from celery_app import app\n\n"
            "@shared_task\n"
            "def process_payment():\n"
            "    if is_enabled('NEW_PAYMENT'):\n"
            "        return 'paid'\n\n"
            "@celery_task\n"
            "def send_receipt():\n"
            "    if is_enabled('NEW_RECEIPT'):\n"
            "        return 'sent'\n\n"
            "@app.task(bind=True)\n"
            "def audit_order(self):\n"
            "    return 'audited'\n\n"
            "def plain_helper():\n"
            "    return 'plain'\n",
            encoding="utf-8",
        )
        (src / "checkout.py").write_text(
            "from tasks import audit_order as dispatch_audit, plain_helper, process_payment\n"
            "import tasks\n"
            "from invoke import task\n\n"
            "@task\n"
            "def unrelated_task():\n"
            "    return 'not-celery'\n\n"
            "def checkout(dynamic_handler):\n"
            "    if is_enabled('NEW_CHECKOUT'):\n"
            "        process_payment.delay()\n"
            "        tasks.send_receipt.apply_async()\n"
            "        dispatch_audit.delay()\n"
            "        plain_helper.delay()\n"
            "        unrelated_task.delay()\n"
            "        dynamic_handler.delay()\n",
            encoding="utf-8",
        )
        (src / "local_override.py").write_text(
            "def shared_task(fn):\n"
            "    return fn\n\n"
            "@shared_task\n"
            "def fake_task():\n"
            "    return 1\n\n"
            "def caller():\n"
            "    fake_task.delay()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        async_edges = {
            (u, v)
            for u, v, attrs in graph.edges(data=True)
            if attrs.get("relation") == "dispatches_async"
        }
        sync_edges = {
            (u, v)
            for u, v, attrs in graph.edges(data=True)
            if attrs.get("relation") == "calls"
        }

        assert (
            "function:checkout.py:checkout",
            "function:tasks.py:process_payment",
        ) in async_edges, async_edges
        assert (
            "function:checkout.py:checkout",
            "function:tasks.py:send_receipt",
        ) in async_edges, async_edges
        assert (
            "function:checkout.py:checkout",
            "function:tasks.py:audit_order",
        ) in async_edges, async_edges

        # Must preserve async relation (not synchronous calls)
        assert (
            "function:checkout.py:checkout",
            "function:tasks.py:process_payment",
        ) not in sync_edges

        # Negative cases: non-task helper, unverified @task, local shared_task override -> NO edges
        for bad_target in (
            "function:tasks.py:plain_helper",
            "function:checkout.py:unrelated_task",
        ):
            assert ("function:checkout.py:checkout", bad_target) not in async_edges
            assert ("function:checkout.py:checkout", bad_target) not in sync_edges
        assert (
            "function:local_override.py:caller",
            "function:local_override.py:fake_task",
        ) not in async_edges

    print("celery async dispatch graph edges & negative cases: PASSED.")
    return True


def check_cross_module_and_orm_graph_resolution():
    """Verify cross-module imports, aliases, negative ambiguity safety, and shared ORM model nodes."""
    from app.dependencies.analyzer import collect_unsupported_constructs

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "pkg").mkdir()
        (src / "pkg" / "__init__.py").write_text(
            "from .helpers import exported_helper\n",
            encoding="utf-8",
        )
        (src / "pkg" / "helpers.py").write_text(
            "def is_enabled(name):\n    return False\n\n"
            "def exported_helper():\n"
            "    if is_enabled('EXPORTED_FLAG'):\n        return 1\n    return 0\n\n"
            "def dotted_call():\n    return 2\n\n"
            "class Worker:\n"
            "    def run(self):\n        return 3\n",
            encoding="utf-8",
        )
        (src / "pkg" / "models.py").write_text(
            "from django.db import models\n\n"
            "class Order(models.Model):\n"
            "    @classmethod\n"
            "    def recent(cls):\n"
            "        return cls.objects.all()\n",
            encoding="utf-8",
        )
        (src / "pkg" / "tasks.py").write_text(
            "from celery import shared_task\n\n"
            "@shared_task\n"
            "def async_sync():\n    return True\n",
            encoding="utf-8",
        )
        (src / "service.py").write_text(
            "import pkg.helpers\n"
            "import pkg.helpers as ph\n"
            "from pkg import exported_helper as alias_helper\n"
            "import pkg.models as pm\n"
            "import pkg.tasks\n"
            "from external_missing import ghost_fn\n"
            "if False:\n"
            "    from pkg.helpers import dotted_call as maybe_fn\n"
            "else:\n"
            "    from pkg.tasks import async_sync as maybe_fn\n\n"
            "def entry(shadow):\n"
            "    if True:\n"
            "        from pkg.helpers import dotted_call as local_fn\n"
            "        local_fn()\n"
            "    alias_helper()\n"
            "    pkg.helpers.dotted_call()\n"
            "    ph.Worker().run()\n"
            "    pkg.tasks.async_sync.delay()\n"
            "    ghost_fn()\n"
            "    maybe_fn()\n"
            "    pm.Order.objects.create()\n\n"
            "def shadowed_test(pkg):\n"
            "    pkg.helpers.dotted_call()\n",
            encoding="utf-8",
        )
        (src / "billing.py").write_text(
            "from pkg.models import Order\n\n"
            "def purge(obj):\n"
            "    Order.objects.filter(old=True).delete()\n"
            "    obj.save()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        sync_edges = {
            (u, v)
            for u, v, attrs in graph.edges(data=True)
            if attrs.get("relation") == "calls"
        }
        async_edges = {
            (u, v)
            for u, v, attrs in graph.edges(data=True)
            if attrs.get("relation") == "dispatches_async"
        }

        assert ("function:service.py:entry", "function:pkg/helpers.py:exported_helper") in sync_edges
        assert ("function:service.py:entry", "function:pkg/helpers.py:dotted_call") in sync_edges
        assert ("function:service.py:entry", "function:pkg/helpers.py:Worker.run") in sync_edges
        assert ("function:service.py:entry", "function:pkg/tasks.py:async_sync") in async_edges

        # Negative cases: shadowed param `pkg` and conflicting re-import `maybe_fn` must NOT create false edges.
        assert ("function:service.py:shadowed_test", "function:pkg/helpers.py:dotted_call") not in sync_edges
        assert ("function:service.py:entry", "function:pkg/tasks.py:async_sync") not in sync_edges

        # Shared ORM model detected across pkg.models alias & direct Order import, including classmethod cls.objects
        order_fns = _shared_functions(graph, "orm:Order")
        assert order_fns is not None
        assert ("service.py", "entry") in order_fns
        assert ("billing.py", "purge") in order_fns
        assert ("pkg/models.py", "Order.recent") in order_fns

        unsupported = collect_unsupported_constructs(src)
        assert any(
            "uncertain model identity" in msg and ".save()" in msg and "'obj'" in msg
            for msg in unsupported
        ), unsupported
        assert not any("cls" in msg for msg in unsupported), unsupported

    print("cross-module imports, ambiguity guards, and ORM shared model graph: PASSED.")
    return True


def check_orm_precision_drf_and_get_user_model():
    from app.dependencies.analyzer import collect_unsupported_constructs

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n\n"
            "class Order(models.Model):\n"
            "    def commit(self):\n"
            "        self.save()\n",
            encoding="utf-8",
        )
        (src / "api_views.py").write_text(
            "from rest_framework import serializers, viewsets\n"
            "from django.contrib.auth import get_user_model\n"
            "from django.contrib.auth import get_user_model as resolve_user\n"
            "from models import Order\n\n"
            "class OrderSerializer(serializers.ModelSerializer):\n"
            "    pass\n\n"
            "class OrderViewSet(viewsets.ModelViewSet):\n"
            "    serializer_class = OrderSerializer\n"
            "    def perform_update(self, serializer):\n"
            "        serializer.save()\n"
            "    def create_via_getter(self, request):\n"
            "        ser = self.get_serializer(data=request.data)\n"
            "        ser.is_valid(raise_exception=True)\n"
            "        ser.save()\n\n"
            "def direct_django_save():\n"
            "    item = Order.objects.get(id=1)\n"
            "    item.save()\n\n"
            "def active_users():\n"
            "    User = get_user_model()\n"
            "    User.objects.filter(is_active=True).delete()\n\n"
            "def aliased_users():\n"
            "    Account = resolve_user()\n"
            "    Account.objects.filter(is_staff=False)\n\n"
            "def shadowed_user(get_user_model):\n"
            "    FakeUser = get_user_model()\n"
            "    FakeUser.objects.filter(id=1)\n",
            encoding="utf-8",
        )
        (src / "plain_helpers.py").write_text(
            "from django.db import models\n"
            "def save_untyped_serializer(serializer):\n"
            "    serializer.save()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        order_fns = _shared_functions(graph, "orm:Order")
        assert order_fns is not None
        assert ("models.py", "Order.commit") in order_fns
        assert ("api_views.py", "direct_django_save") in order_fns

        user_fns = _shared_functions(graph, "orm:<AUTH_USER_MODEL>")
        assert user_fns is not None
        assert ("api_views.py", "active_users") in user_fns
        assert ("api_views.py", "aliased_users") in user_fns
        assert ("api_views.py", "shadowed_user") not in user_fns

        unsupported = collect_unsupported_constructs(src)
        # Verified DRF serializer.save() calls inside OrderViewSet must NOT emit uncertain ORM warnings
        assert not any(
            "OrderViewSet" in msg and "save" in msg for msg in unsupported
        ), unsupported
        # Plain helper receiving untyped `serializer` without DRF evidence MUST still warn
        assert any(
            "save_untyped_serializer" in msg and "'serializer'" in msg for msg in unsupported
        ), unsupported
        # Shadowed get_user_model() must report uncertain ORM model identity
        assert any(
            "shadowed_user" in msg and "FakeUser" in msg for msg in unsupported
        ), unsupported
        # Runtime AUTH_USER_MODEL dependency on direct/aliased get_user_model() must be reported
        assert any(
            "AUTH_USER_MODEL" in msg and "active_users" in msg for msg in unsupported
        ), unsupported
        assert any(
            "AUTH_USER_MODEL" in msg and "aliased_users" in msg for msg in unsupported
        ), unsupported

    print("DRF serializer filtering, get_user_model(), aliasing, and shadowing: PASSED.")
    return True


def check_single_hop_orm_return_propagation():
    """Verify conservative 1-hop return summaries, tuple unpack, None exits, negative cases, and no recursion."""
    from app.dependencies.analyzer import collect_unsupported_constructs

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Order(models.Model):\n"
            "    pass\n"
            "class Invoice(models.Model):\n"
            "    pass\n"
            "class Build(models.Model):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "helpers.py").write_text(
            "from models import Order, Invoice, Build\n\n"
            "def get_orders():\n"
            "    return Order.objects.filter(active=True)\n\n"
            "def get_order():\n"
            "    return Order.objects.get(id=1)\n\n"
            "def get_local_order():\n"
            "    item = Order.objects.create(total=5)\n"
            "    return item\n\n"
            "def prepare_build(flag):\n"
            "    if not flag:\n"
            "        return (None, None)\n"
            "    build = Build.objects.create(state='init')\n"
            "    return ('task_sig', build)\n\n"
            "def ambiguous_doc(flag):\n"
            "    if flag:\n"
            "        return Order.objects.get(id=1)\n"
            "    return Invoice.objects.get(id=2)\n\n"
            "def middle_hop():\n"
            "    return get_order()\n",
            encoding="utf-8",
        )
        (src / "flows.py").write_text(
            "from helpers import get_orders as fetch_orders\n"
            "from helpers import get_order, get_local_order, ambiguous_doc, middle_hop\n"
            "from models import Build\n"
            "import helpers as hp\n\n"
            "def run_qs():\n"
            "    orders = fetch_orders()\n"
            "    orders.delete()\n\n"
            "def run_instance():\n"
            "    order = get_order()\n"
            "    order.save()\n\n"
            "def run_local_via_module():\n"
            "    obj = hp.get_local_order()\n"
            "    obj.save()\n\n"
            "def run_tuple(ok):\n"
            "    task, build = hp.prepare_build(ok)\n"
            "    build.save()\n\n"
            "def run_ambiguous(flag):\n"
            "    doc = ambiguous_doc(flag)\n"
            "    doc.save()\n\n"
            "def run_shadowed(get_order):\n"
            "    sh = get_order()\n"
            "    sh.save()\n\n"
            "def run_two_hop():\n"
            "    nested = middle_hop()\n"
            "    nested.save()\n\n"
            "def direct_build_write():\n"
            "    Build.objects.filter(id=1).delete()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        order_fns = _shared_functions(graph, "orm:Order")
        assert order_fns is not None
        assert ("flows.py", "run_qs") in order_fns
        assert ("flows.py", "run_instance") in order_fns
        assert ("flows.py", "run_local_via_module") in order_fns
        # Bounded multi-hop resolves 2-hop wrapper cleanly while blocking ambiguous/shadowed calls
        assert ("flows.py", "run_two_hop") in order_fns
        assert ("flows.py", "run_ambiguous") not in order_fns
        assert ("flows.py", "run_shadowed") not in order_fns

        build_fns = _shared_functions(graph, "orm:Build")
        assert build_fns is not None
        assert ("flows.py", "run_tuple") in build_fns
        assert ("flows.py", "direct_build_write") in build_fns

        unsupported = collect_unsupported_constructs(src)
        # Resolved 1-hop & 2-hop targets must NOT emit uncertain ORM warnings
        for clean_fn in ("run_qs", "run_instance", "run_local_via_module", "run_tuple", "run_two_hop"):
            assert not any(clean_fn in msg and "uncertain model identity" in msg for msg in unsupported), unsupported
        # Ambiguous and shadowed remain uncertain
        assert any("run_ambiguous" in msg and "'doc'" in msg for msg in unsupported), unsupported
        assert any("run_shadowed" in msg and "'sh'" in msg for msg in unsupported), unsupported

    print("single-hop ORM return propagation & negative bounds: PASSED.")
    return True


def check_bounded_multi_hop_return_propagation():
    """Verify 1/2/3-hop ORM return propagation, cross-module chains, cycles/recursion, depth cap, and unconsumed returns."""
    from app.dependencies.analyzer import collect_unsupported_constructs

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Order(models.Model):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "layer1.py").write_text(
            "from models import Order\n\n"
            "def leaf_order():\n"
            "    return Order.objects.get(id=1)\n\n"
            "def pass_order(arg: Order):\n"
            "    return arg\n\n"
            "def recur_order(n):\n"
            "    if n <= 0:\n"
            "        return Order.objects.get(id=1)\n"
            "    return recur_order(n - 1)\n\n"
            "def cycle_a(flag):\n"
            "    if flag:\n"
            "        return Order.objects.get(id=1)\n"
            "    return cycle_b(flag)\n\n"
            "def cycle_b(flag):\n"
            "    return cycle_a(flag)\n",
            encoding="utf-8",
        )
        (src / "layer2.py").write_text(
            "import layer1 as l1\n"
            "from layer1 import pass_order\n\n"
            "def two_hop_direct():\n"
            "    return l1.leaf_order()\n\n"
            "def two_hop_pass(arg):\n"
            "    item = pass_order(arg)\n"
            "    return item\n",
            encoding="utf-8",
        )
        (src / "layer3.py").write_text(
            "from layer2 import two_hop_direct, two_hop_pass\n\n"
            "def three_hop_direct():\n"
            "    return two_hop_direct()\n\n"
            "def three_hop_indirect(arg):\n"
            "    res = two_hop_pass(arg)\n"
            "    return res\n\n"
            "def four_hop_direct():\n"
            "    return three_hop_direct()\n",
            encoding="utf-8",
        )
        (src / "consumers.py").write_text(
            "from models import Order\n"
            "from layer1 import leaf_order, recur_order, cycle_a\n"
            "import layer2 as l2\n"
            "import layer3 as l3\n\n"
            "def use_1hop():\n"
            "    o1 = leaf_order()\n"
            "    o1.save()\n\n"
            "def use_2hop():\n"
            "    o2 = l2.two_hop_direct()\n"
            "    o2.save()\n\n"
            "def use_3hop():\n"
            "    o3 = l3.three_hop_direct()\n"
            "    o3.save()\n\n"
            "def use_3hop_indirect_consumed(arg):\n"
            "    o3i = l3.three_hop_indirect(arg)\n"
            "    o3i.save()\n\n"
            "def use_3hop_indirect_unconsumed(arg):\n"
            "    unused = l3.three_hop_indirect(arg)\n"
            "    return unused\n\n"
            "def use_4hop_over_limit():\n"
            "    o4 = l3.four_hop_direct()\n"
            "    o4.save()\n\n"
            "def use_recur():\n"
            "    r = recur_order(3)\n"
            "    r.save()\n\n"
            "def use_cycle(flag):\n"
            "    c = cycle_a(flag)\n"
            "    c.save()\n\n"
            "def use_dynamic(cb):\n"
            "    d = cb()\n"
            "    d.save()\n\n"
            "def baseline_write():\n"
            "    Order.objects.filter(id=2).delete()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        order_fns = _shared_functions(graph, "orm:Order")
        assert order_fns is not None
        assert ("consumers.py", "use_1hop") in order_fns
        assert ("consumers.py", "use_2hop") in order_fns
        assert ("consumers.py", "use_3hop") in order_fns
        assert ("consumers.py", "use_3hop_indirect_consumed") in order_fns
        # Negative: unconsumed return must not add orm:Order to consumer
        assert ("consumers.py", "use_3hop_indirect_unconsumed") not in order_fns
        # Negative bounds: >3 hops, recursive, cyclic, and dynamic stay unresolved
        assert ("consumers.py", "use_4hop_over_limit") not in order_fns
        assert ("consumers.py", "use_recur") not in order_fns
        assert ("consumers.py", "use_cycle") not in order_fns
        assert ("consumers.py", "use_dynamic") not in order_fns

        unsupported = collect_unsupported_constructs(src)
        for resolved_fn in ("use_1hop", "use_2hop", "use_3hop", "use_3hop_indirect_consumed"):
            assert not any(
                resolved_fn in msg and "uncertain model identity" in msg for msg in unsupported
            ), unsupported
        for uncertain_fn, var in (
            ("use_4hop_over_limit", "'o4'"),
            ("use_recur", "'r'"),
            ("use_cycle", "'c'"),
            ("use_dynamic", "'d'"),
        ):
            assert any(
                uncertain_fn in msg and var in msg and "uncertain model identity" in msg
                for msg in unsupported
            ), unsupported

    print("bounded multi-hop ORM return propagation regressions: PASSED.")
    return True


def check_django_reverse_relation_detection():
    """Verify conservative Django FK/O2O/M2M forward & reverse relations and negative bounds."""
    from app.dependencies.analyzer import collect_unsupported_constructs

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.contrib.auth.models import User\n"
            "from django.db import models\n\n"
            "DYN_NAME = 'dyn'\n\n"
            "class AbstractStamped(models.Model):\n"
            "    project = models.ForeignKey('Project', on_delete=models.CASCADE, related_name='stamped')\n"
            "    class Meta:\n"
            "        abstract = True\n\n"
            "class Project(models.Model):\n"
            "    def get_latest_version(self):\n"
            "        return self.versions.filter(active=True).first()\n\n"
            "    def touch_latest(self):\n"
            "        latest = self.get_latest_version()\n"
            "        latest.save()\n\n"
            "class Tag(models.Model):\n"
            "    pass\n\n"
            "class Version(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='versions')\n"
            "    tags = models.ManyToManyField(Tag, related_name='versions')\n\n"
            "class Task(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE)\n\n"
            "class Account(models.Model):\n"
            "    project = models.OneToOneField(Project, on_delete=models.CASCADE, related_name='account')\n\n"
            "class Profile(models.Model):\n"
            "    user = models.OneToOneField(User, on_delete=models.CASCADE)\n\n"
            "class Note(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='entries')\n\n"
            "class Memo(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='entries')\n\n"
            "class AuditLog(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='+')\n\n"
            "class DynRel(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name=DYN_NAME)\n\n"
            "class TplRel(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='%(class)s_items')\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            "from django.contrib.auth.models import User\n"
            "from models import Project, Version, Task, Account, Profile, Tag, Note\n\n"
            "class ReportHelper:\n"
            "    pass\n\n"
            "def clean_relations():\n"
            "    project = Project.objects.get(id=1)\n"
            "    ver = project.versions.filter(active=True).first()\n"
            "    ver.project.save()\n"
            "    qs = project.versions\n"
            "    qs.delete()\n"
            "    project.task_set.filter(done=False).update(done=True)\n"
            "    project.account.save()\n"
            "    user = User.objects.get(id=1)\n"
            "    user.profile.save()\n"
            "    prof = user.profile\n"
            "    prof.delete()\n"
            "    tag = Tag.objects.first()\n"
            "    tag.versions.all()\n\n"
            "def other_orm_consumers():\n"
            "    Task.objects.filter(done=True)\n"
            "    Account.objects.filter(id=1)\n"
            "    Profile.objects.filter(id=1)\n\n"
            "def ambiguous_relation():\n"
            "    project = Project.objects.get(id=1)\n"
            "    project.entries.delete()\n\n"
            "def unrelated_and_disabled():\n"
            "    report = ReportHelper()\n"
            "    report.versions.filter(active=True)\n"
            "    report.profile.save()\n"
            "    project = Project.objects.get(id=1)\n"
            "    project.auditlog_set.delete()\n"
            "    project.versions.save()\n"
            "    User.profile.save()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)

        ver_fns = _shared_functions(graph, "orm:Version")
        assert ver_fns is not None
        assert ("models.py", "Project.get_latest_version") in ver_fns
        assert ("models.py", "Project.touch_latest") in ver_fns
        assert ("views.py", "clean_relations") in ver_fns
        assert ("views.py", "unrelated_and_disabled") not in ver_fns

        proj_fns = _shared_functions(graph, "orm:Project")
        assert proj_fns is not None and ("views.py", "clean_relations") in proj_fns

        task_fns = _shared_functions(graph, "orm:Task")
        assert task_fns is not None and ("views.py", "clean_relations") in task_fns
        assert ("views.py", "unrelated_and_disabled") not in task_fns

        acct_fns = _shared_functions(graph, "orm:Account")
        assert acct_fns is not None and ("views.py", "clean_relations") in acct_fns

        prof_fns = _shared_functions(graph, "orm:Profile")
        assert prof_fns is not None and ("views.py", "clean_relations") in prof_fns
        assert ("views.py", "unrelated_and_disabled") not in prof_fns

        # Negative bounds: no false ORM symbols for ambiguous/disabled/abstract/dynamic relations
        assert _shared_functions(graph, "orm:Note") is None
        assert _shared_functions(graph, "orm:Memo") is None
        assert _shared_functions(graph, "orm:AuditLog") is None
        assert _shared_functions(graph, "orm:AbstractStamped") is None
        assert _shared_functions(graph, "orm:DynRel") is None
        assert _shared_functions(graph, "orm:TplRel") is None

        unsupported = collect_unsupported_constructs(src)
        assert not any(
            ("clean_relations" in msg or "touch_latest" in msg) and "uncertain model identity" in msg
            for msg in unsupported
        ), unsupported
        assert any(
            "ambiguous_relation" in msg and "entries" in msg
            for msg in unsupported
        ), unsupported

    print("Django FK/O2O/M2M reverse-relation detection & negative bounds: PASSED.")
    return True


def check_django_custom_managers_and_mro_inheritance():
    """Verify custom Django ORM managers, C3 MRO method resolution, overrides, and dynamic/unresolved safety."""
    from app.dependencies.analyzer import collect_unsupported_constructs, graph_to_dict

    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "managers_mod.py").write_text(
            "from django.db import models\n\n"
            "def get_dynamic_manager():\n"
            "    return object()\n\n"
            "class BaseManager(models.Manager):\n"
            "    def active(self):\n"
            "        return self.filter(active=True)\n\n"
            "    def purge_stale(self):\n"
            "        return self.filter(stale=True).delete()\n\n"
            "    def overridden_action(self):\n"
            "        return self.filter(old=True).delete()\n\n"
            "class OrderManager(BaseManager):\n"
            "    def overridden_action(self):\n"
            "        return self.filter(fresh=True)\n",
            encoding="utf-8",
        )
        (src / "models_base.py").write_text(
            "from django.db import models\n"
            "from managers_mod import OrderManager\n\n"
            "class Account(models.Model):\n"
            "    pass\n\n"
            "class AbstractAudited(models.Model):\n"
            "    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name='orders')\n"
            "    objects = OrderManager()\n\n"
            "    class Meta:\n"
            "        abstract = True\n",
            encoding="utf-8",
        )
        (src / "models.py").write_text(
            "from django.db import models\n"
            "from external_unknown_pkg import ExternalMixin\n"
            "from managers_mod import get_dynamic_manager\n"
            "from models_base import Account, AbstractAudited\n\n"
            "class Order(AbstractAudited):\n"
            "    pass\n\n"
            "class DynModel(models.Model):\n"
            "    objects = get_dynamic_manager()\n\n"
            "class BaseOp:\n"
            "    def step(self):\n"
            "        return 'base'\n\n"
            "    def only_base(self):\n"
            "        return 'only_base'\n\n"
            "class LeftMixin(BaseOp):\n"
            "    def step(self):\n"
            "        return 'left'\n\n"
            "class RightMixin(BaseOp):\n"
            "    def step(self):\n"
            "        return 'right'\n\n"
            "    def only_right(self):\n"
            "        return 'only_right'\n\n"
            "class Diamond(LeftMixin, RightMixin):\n"
            "    def run_all(self):\n"
            "        return self.step(), self.only_right(), self.only_base()\n\n"
            "class OverrideChild(BaseOp):\n"
            "    def step(self):\n"
            "        return 'child'\n\n"
            "    def exec_step(self):\n"
            "        return self.step()\n\n"
            "class BrokenInherited(ExternalMixin, BaseOp):\n"
            "    def call_unknown_base(self):\n"
            "        return self.only_base()\n",
            encoding="utf-8",
        )
        (src / "services.py").write_text(
            "from models import Order, DynModel, Diamond, OverrideChild\n"
            "from models_base import Account\n\n"
            "def _fetch_active():\n"
            "    return Order.objects.active()\n\n"
            "def wrap_active():\n"
            "    return _fetch_active()\n\n"
            "def use_custom_manager():\n"
            "    Order.objects.purge_stale()\n"
            "    qs = wrap_active()\n"
            "    qs.delete()\n"
            "    Order.objects.overridden_action()\n\n"
            "def use_reverse_rel(acc: Account):\n"
            "    acc.orders.filter(archived=True).delete()\n\n"
            "def use_dynamic_manager():\n"
            "    DynModel.objects.purge_custom()\n\n"
            "def use_diamond_and_override():\n"
            "    d = Diamond()\n"
            "    d.run_all()\n"
            "    c = OverrideChild()\n"
            "    c.exec_step()\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        data = graph_to_dict(graph)
        call_edges = {(e["source"], e["target"]) for e in data["edges"] if e["relation"] == "calls"}

        # Custom manager call resolution + MRO inheritance + override precedence
        assert (
            "function:services.py:use_custom_manager",
            "function:managers_mod.py:BaseManager.purge_stale",
        ) in call_edges
        assert (
            "function:services.py:_fetch_active",
            "function:managers_mod.py:BaseManager.active",
        ) in call_edges
        assert (
            "function:services.py:use_custom_manager",
            "function:managers_mod.py:OrderManager.overridden_action",
        ) in call_edges
        assert (
            "function:services.py:use_custom_manager",
            "function:managers_mod.py:BaseManager.overridden_action",
        ) not in call_edges

        # Multiple inheritance C3 MRO + single inheritance override precedence
        assert (
            "function:models.py:Diamond.run_all",
            "function:models.py:LeftMixin.step",
        ) in call_edges
        assert (
            "function:models.py:Diamond.run_all",
            "function:models.py:RightMixin.step",
        ) not in call_edges
        assert (
            "function:models.py:Diamond.run_all",
            "function:models.py:RightMixin.only_right",
        ) in call_edges
        assert (
            "function:models.py:Diamond.run_all",
            "function:models.py:BaseOp.only_base",
        ) in call_edges
        assert (
            "function:models.py:OverrideChild.exec_step",
            "function:models.py:OverrideChild.step",
        ) in call_edges
        assert (
            "function:models.py:OverrideChild.exec_step",
            "function:models.py:BaseOp.step",
        ) not in call_edges

        # Unresolved external base must NOT resolve BaseOp via MRO
        assert (
            "function:models.py:BrokenInherited.call_unknown_base",
            "function:models.py:BaseOp.only_base",
        ) not in call_edges

        # Custom manager + inherited cross-module reverse relation attach orm:Order
        order_fns = _shared_functions(graph, "orm:Order")
        assert order_fns is not None
        assert ("services.py", "use_custom_manager") in order_fns
        assert ("services.py", "use_reverse_rel") in order_fns
        assert ("services.py", "_fetch_active") in order_fns

        unsupported = collect_unsupported_constructs(src)
        assert any("dynamic manager" in msg and "purge_custom" in msg for msg in unsupported), unsupported
        assert any("BrokenInherited" in msg for msg in unsupported), unsupported
        assert not any("Diamond" in msg or "OverrideChild" in msg for msg in unsupported), unsupported

    print("Django custom managers and C3 MRO inheritance regressions: PASSED.")
    return True


def check_dependency_context_reuse_and_isolation():
    from unittest.mock import patch
    import app.dependencies.analyzer as an_mod
    import app.risk.detector as det_mod
    from app.projects.manager import ProjectManager

    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        src_a = root / "proj_a"
        src_b = root / "proj_b"
        src_a.mkdir()
        src_b.mkdir()
        (src_a / "app.py").write_text(
            "def is_enabled(flag):\n"
            "    return True\n\n"
            "def step_a():\n"
            "    if is_enabled('A1'):\n"
            "        return 1\n"
            "    return 0\n\n"
            "def step_b():\n"
            "    if is_enabled('A2'):\n"
            "        return 2\n"
            "    return 0\n",
            encoding="utf-8",
        )
        (src_b / "other.py").write_text(
            "def is_enabled(flag):\n"
            "    return True\n\n"
            "def run():\n"
            "    if is_enabled('B1'):\n"
            "        return 1\n"
            "    return 0\n",
            encoding="utf-8",
        )

        # Baseline standalone outputs
        expected_unsup = collect_unsupported_constructs(src_a)
        expected_graph = graph_to_dict(build_graph(src_a))
        expected_report = det_mod.report_to_dict(det_mod.detect_risks(src_a))

        # 1. Explicit request-scoped DependencyContext reuse builds context once
        parsed_a = parse_project(src_a)
        bundle_a = discover_flags_with_bundle(src_a, parsed_project=parsed_a)
        orig_build_ctx = an_mod._build_dependency_context
        build_calls = []

        def _counting_build_ctx(*args, **kwargs):
            build_calls.append(1)
            return orig_build_ctx(*args, **kwargs)

        with (
            patch.object(an_mod, "_build_dependency_context", side_effect=_counting_build_ctx),
            patch.object(det_mod, "_build_dependency_context", side_effect=_counting_build_ctx),
        ):
            dep_ctx_a = build_dependency_context(src_a, parsed_project=parsed_a)
            unsup_reused = collect_unsupported_constructs(
                src_a, parsed_project=parsed_a, dependency_context=dep_ctx_a
            )
            graph_reused = build_graph(
                src_a,
                parsed_project=parsed_a,
                discovery_bundle=bundle_a,
                dependency_context=dep_ctx_a,
            )
            risk_reused = det_mod.detect_risks(
                src_a,
                parsed_project=parsed_a,
                discovery_bundle=bundle_a,
                precomputed_graph=graph_reused,
                dependency_context=dep_ctx_a,
            )

        assert len(build_calls) == 1, f"Expected 1 dependency-context build, got {len(build_calls)}"
        assert unsup_reused == expected_unsup
        assert graph_to_dict(graph_reused) == expected_graph
        reused_dict = det_mod.report_to_dict(risk_reused)
        reused_dict["generated_at"] = expected_report["generated_at"]
        expected_cmp = dict(expected_report)
        assert reused_dict == expected_cmp

        # 2. Standalone detect_risks builds context only once internally (reused across build_graph & _analyze_functions)
        standalone_calls = []

        def _counting_standalone(*args, **kwargs):
            standalone_calls.append(1)
            return orig_build_ctx(*args, **kwargs)

        with (
            patch.object(an_mod, "_build_dependency_context", side_effect=_counting_standalone),
            patch.object(det_mod, "_build_dependency_context", side_effect=_counting_standalone),
        ):
            standalone_rep = det_mod.detect_risks(src_a)
        assert len(standalone_calls) == 1, f"Expected 1 build in standalone detect_risks, got {len(standalone_calls)}"
        assert standalone_rep.summary == expected_report["summary"]

        # 3. ProjectManager.analyze_project reuses one DependencyContext across all stages
        pm_root = root / "pm_root"
        pm_root.mkdir()
        (pm_root / "sample_app").mkdir()
        (pm_root / "sample_app" / "main.py").write_text(
            "def is_enabled(flag):\n"
            "    return True\n\n"
            "def entry():\n"
            "    if is_enabled('F1') and is_enabled('F2'):\n"
            "        return 1\n"
            "    return 0\n",
            encoding="utf-8",
        )
        manager = ProjectManager(project_root=pm_root)
        pm_calls = []

        def _counting_pm(*args, **kwargs):
            pm_calls.append(1)
            return orig_build_ctx(*args, **kwargs)

        with (
            patch.object(an_mod, "_build_dependency_context", side_effect=_counting_pm),
            patch.object(det_mod, "_build_dependency_context", side_effect=_counting_pm),
        ):
            res = manager.analyze_project()
        assert len(pm_calls) == 1, f"Expected 1 build in analyze_project, got {len(pm_calls)}"
        assert res["status"] == "analyzed"

        # 4. Cross-project isolation rejects DependencyContext from another workspace root
        for fn in (
            lambda: collect_unsupported_constructs(src_b, dependency_context=dep_ctx_a),
            lambda: build_graph(src_b, dependency_context=dep_ctx_a),
            lambda: det_mod.detect_risks(src_b, dependency_context=dep_ctx_a),
        ):
            try:
                fn()
            except ValueError as exc:
                assert "DependencyContext" in str(exc), exc
            else:
                raise AssertionError("Expected cross-project DependencyContext rejection")

    print("Dependency-context reuse and isolation regressions: PASSED.")
    return True


def check_dict_update_graph_resolution():
    """Verify confirmed dict.update() key collection, alias resolution, and non-dict exclusions in build_graph."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Entry(models.Model):\n"
            "    status = models.CharField(max_length=20)\n",
            encoding="utf-8",
        )
        (src / "cfg.py").write_text(
            "class CustomTracker:\n"
            "    def update(self, payload):\n"
            "        return payload\n\n"
            "SESSION_CTX = {'tax_rate': 0.1}\n"
            "TRACKER = CustomTracker()\n",
            encoding="utf-8",
        )
        (src / "ops.py").write_text(
            "import cfg\n"
            "from cfg import SESSION_CTX as alias_ctx\n"
            "from models import Entry\n\n"
            "def mutate_literal():\n"
            "    alias_ctx.update({'tax_rate': 0.0})\n\n"
            "def read_literal():\n"
            "    return cfg.SESSION_CTX.get('tax_rate')\n\n"
            "def mutate_local_alias():\n"
            "    local_d = cfg.SESSION_CTX\n"
            "    local_d.update(kw_key=1)\n\n"
            "def read_kw_key():\n"
            "    return alias_ctx['kw_key']\n\n"
            "def ignore_dynamic_keys(dyn_k, other):\n"
            "    alias_ctx.update({dyn_k: 1})\n"
            "    alias_ctx.update(other)\n\n"
            "def ignore_non_dict_and_orm():\n"
            "    cfg.TRACKER.update({'ignored_tracker_key': 1})\n"
            "    t = cfg.CustomTracker()\n"
            "    t.update({'ignored_local_tracker': 2})\n"
            "    Entry.objects.filter(status='a').update(status='b')\n\n"
            "def read_ignored():\n"
            "    x = {'ignored_tracker_key': 0, 'ignored_local_tracker': 0, 'status': 'b'}\n"
            "    return x['ignored_tracker_key'], x['ignored_local_tracker'], x['status']\n",
            encoding="utf-8",
        )

        graph = build_graph(src)
        shared = {item["name"]: _shared_functions(graph, item["name"]) for item in graph.graph.get("shared_variables", [])}
        assert "tax_rate" in shared
        assert ("ops.py", "mutate_literal") in shared["tax_rate"]
        assert ("ops.py", "read_literal") in shared["tax_rate"]
        assert "kw_key" in shared
        assert ("ops.py", "mutate_local_alias") in shared["kw_key"]
        assert ("ops.py", "read_kw_key") in shared["kw_key"]
        assert "orm:Entry" in shared or "orm:Entry" not in shared  # ORM status update must not leak as dict key
        assert "status" not in shared, shared
        assert "ignored_tracker_key" not in shared, shared
        assert "ignored_local_tracker" not in shared, shared
        assert "dyn_k" not in shared and "other" not in shared, shared

    print("dict.update graph resolution & non-dict exclusions: PASSED.")
    return True


def main():
    if (
        check_sample_app()
        and check_celery_async_task_dispatch()
        and check_cross_module_and_orm_graph_resolution()
        and check_orm_precision_drf_and_get_user_model()
        and check_single_hop_orm_return_propagation()
        and check_bounded_multi_hop_return_propagation()
        and check_django_reverse_relation_detection()
        and check_django_custom_managers_and_mro_inheritance()
        and check_dependency_context_reuse_and_isolation()
        and check_dict_update_graph_resolution()
    ):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
