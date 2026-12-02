"""Export MAL technique metadata from any instantiated graph or simulation path."""
from collections import defaultdict
import csv
import heapq
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HEADERS = ("Asset", "Attack Step", "Tactic", "ATT&CK Technique", "ATLAS Technique", "Simulation")
ID = r"(?:AML\.)?T\d{4}(?:\.\d{3})?"
LABEL = re.compile(rf"({ID})(?:\s*[-–:]\s*(.+))?")
URL = re.compile(r"https?://attack\.mitre\.org/techniques/(T\d{4})(?:/(\d{3}))?/?")

def technique_labels(info):
    """Generic MAL metadata can hold one or several semicolon-separated mappings."""
    attack, atlas = [], []
    for value in (info.get("technique"), info.get("reportTechnique"), info.get("user")):
        for item in (value or "").split(";"):
            item = item.strip()
            match = LABEL.fullmatch(item)
            if match:
                tid, name = match.groups()
            else:
                link = URL.fullmatch(item)
                if not link:
                    continue
                tid = ".".join(part for part in link.groups() if part)
                name = None
            target = atlas if tid.startswith("AML.") else attack
            if tid not in target:
                target.append(tid)
                yield target is atlas, f"{tid} ({name})" if name else tid


def recorded_successors(attack_graph, trace, graph_snapshot):
    """Keep graph edges whose endpoints were observed in forward order."""
    position = {name: index for index, name in enumerate(trace)}
    children = defaultdict(set)
    if graph_snapshot is None:
        edges = ((node.full_name, child.full_name)
                 for node in attack_graph.nodes.values() if node.full_name in position
                 for child in node.children)
    else:
        nodes, links = graph_snapshot[:2]
        edges = ((nodes[parent][0], nodes[child][0]) for parent, child in links)
    for parent, child in edges:
        if parent in position and child in position and position[parent] < position[child]:
            children[parent].add((position[child], child))
    return children


def contextual_tactics(name, applicable, children, auxiliary, attack_graph):
    """Use the earliest later technique connected through observed helper steps."""
    if len(applicable) < 2:
        return applicable
    pending = list(children.get(name, ()))
    heapq.heapify(pending)
    visited = set()
    while pending:
        _, child = heapq.heappop(pending)
        if child in visited:
            continue
        visited.add(child)
        if child in auxiliary:
            for successor in children.get(child, ()):
                heapq.heappush(pending, successor)
            continue
        info = attack_graph.get_node_by_full_name(child).lg_attack_step.info or {}
        next_tactics = {t.strip() for t in (info.get("tactic") or "").split(";")}
        overlap = [t for t in applicable if t in next_tactics]
        return overlap if len(overlap) == 1 else applicable
    return applicable


def export_mapping_table(attack_graph, performed=None, entry_point=None, attack_path=None,
                         auxiliary_steps=(), *, scenario_name="model", output_dir=ROOT / "output",
                         run_label=None, case_tactics=None, graph_snapshot=None):
    """With a path, include its unreached steps. With only a trace, report its steps.
    With neither, list the instantiated model. An unordered trace is sorted by name.
    """
    if performed is None:
        trace = []
    elif isinstance(performed, (set, frozenset)):
        trace = sorted(performed)
    else:
        trace = list(performed)
    initial = [entry_point] if entry_point else []
    reached = set(initial + trace)
    if attack_path is not None:
        names = initial + list(attack_path) + trace
    elif performed is not None:
        names = initial + trace
    else:
        names = sorted(n.full_name for n in attack_graph.nodes.values()
                       if n.type in ("and", "or"))
    children = {}
    if performed is not None and not isinstance(performed, (set, frozenset)):
        # CSV rows summarize unique nodes. A repeated action makes its occurrence
        # ambiguous, so retain the MAL candidates for that run.
        ordered = trace if entry_point in trace else initial + trace
        if len(set(ordered)) == len(ordered):
            children = recorded_successors(attack_graph, ordered, graph_snapshot)
    selections = dict(case_tactics or {})
    rows = []
    auxiliary = set(auxiliary_steps)
    for name in dict.fromkeys(names):
        if name in auxiliary:
            continue
        node = attack_graph.get_node_by_full_name(name)
        if node is None:
            raise ValueError(f"Unknown MAL graph node: {name}")
        info = node.lg_attack_step.info or {}
        attack, atlas = [], []
        for is_atlas, label in technique_labels(info):
            (atlas if is_atlas else attack).append(label)
        status = "MODELLED" if performed is None else ("REACHED" if name in reached else "NOT REACHED")
        applicable = [t.strip() for t in (info.get("tactic") or "").split(";") if t.strip()]
        selected = selections.pop(name, ())
        if isinstance(selected, str):
            selected = selected.split(";")
        selected = list(dict.fromkeys(t.strip() for t in selected if t.strip()))
        invalid = [t for t in selected if t not in applicable]
        if invalid:
            raise ValueError(f"{name}: {invalid} outside MAL applicable tactics {applicable}")
        reported = selected or contextual_tactics(name, applicable, children, auxiliary, attack_graph)
        rows.append((node.model_asset.name, node.name, "; ".join(reported),
                     "; ".join(attack), "; ".join(atlas), status))
    if selections:
        raise ValueError(f"Case tactic selections reference unreported nodes: {sorted(selections)}")
    stem = scenario_name + (f"_{run_label}" if run_label else "") + "_mapping.csv"
    output = Path(output_dir) / Path(stem).name
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.writer(stream)
        writer.writerow(HEADERS)
        writer.writerows(rows)
    print(f"Mapping table: {output} ({len(rows)} steps)")
    return output
