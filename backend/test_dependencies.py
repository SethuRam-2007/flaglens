"""Prove the dependency graph on sample_app.

From the flaglens folder:

    python backend/test_dependencies.py
"""

import json
import sys
import tempfile
from pathlib import Path

import networkx as nx

from app.dependencies.analyzer import build_graph, format_report, save_graph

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


def main():
    if check_sample_app():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
