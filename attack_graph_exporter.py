"""Render MAL attack graphs with Graphviz; no additional Python packages needed."""

import json
from collections import defaultdict
from pathlib import Path
import shutil
import subprocess


def _defense_default(node):
    """[Enabled] / [Disabled] / Bernoulli(p) as written in the MAL language."""
    ttc = node.ttc if isinstance(node.ttc, dict) else {}
    name = ttc.get('name')
    if name == 'Enabled':
        return 'Enabled'
    if name == 'Bernoulli':
        args = ttc.get('arguments') or ['?']
        return f'Bernoulli({args[0]})'
    return 'Disabled'


def snapshot_attack_graph(attack_graph):
    """Capture the generated graph before simulation can alter its state."""
    nodes = {
        node.id: (node.full_name, node.type)
        for node in attack_graph.nodes.values()
    }
    edges = {
        (node.id, child.id)
        for node in attack_graph.nodes.values()
        for child in node.children
        if child.id in nodes
    }
    state = {
        # Defence defaults from the .mal files (used when no simulator is given)
        'defense_default': {
            node.id: _defense_default(node)
            for node in attack_graph.nodes.values()
            if node.type == 'defense'
        },
        # Existence conditions (exist / notExist steps)
        'existence': {
            node.id: getattr(node, 'existence_status', None)
            for node in attack_graph.nodes.values()
            if str(node.type).lower() in ('exist', 'notexist')
        },
    }
    return nodes, edges, state


def _enabled_defenses(nodes, state, simulator):
    """Defences that are on, and where that information comes from."""
    if simulator is not None:
        try:
            sim_state = simulator.sim_state
            enabled = {node.id for node in sim_state.enabled_defenses}
            impossible = {node.id for node in
                          sim_state.graph_state.impossible_attack_steps}
            return enabled, impossible, 'simulation run'
        except AttributeError:
            print('[GRAPH WARNING] This malsim version does not expose the '
                  'enabled defences; using the MAL defaults instead.')
    enabled = {node_id for node_id, default in state['defense_default'].items()
               if default == 'Enabled'}
    return enabled, set(), 'MAL defaults'


def _unreachable_nodes(nodes, edges, state, enabled, impossible):
    """Nodes cut off by enabled defences, with malsim's viability rules:
    an enabled defence is unviable; an AND step is unviable when any parent
    is; an OR step when all its parents are; unviability propagates."""
    parents = defaultdict(set)
    children = defaultdict(set)
    for source, target in edges:
        parents[target].add(source)
        children[source].add(target)

    unviable = set(impossible) | set(enabled)
    for node_id, exists in state.get('existence', {}).items():
        kind = str(nodes[node_id][1]).lower()
        if exists is not None and (exists is False if kind == 'exist' else exists is True):
            unviable.add(node_id)

    queue = list(unviable)
    while queue:
        current = queue.pop()
        for child in children[current]:
            if child in unviable:
                continue
            kind = str(nodes[child][1]).lower()
            if kind == 'and' or (kind == 'or' and parents[child] <= unviable):
                unviable.add(child)
                queue.append(child)
    return unviable


def _quote(value):
    return json.dumps(str(value), ensure_ascii=False)


def _attributes(**attributes):
    return ', '.join(f'{key}={_quote(value)}' for key, value in attributes.items())


def _render_graph(nodes, edges, selected, planned, performed, entry_point,
                  auxiliary, output_base, title, focused,
                  enabled, unreachable, defense_default, source):
    lines = [
        'digraph AttackGraph {',
        '  graph [' + _attributes(rankdir='TB' if focused else 'LR',
                                    bgcolor='white', labelloc='t',
                                    label=f'{title}\nDefence states: {source}',
                                    fontsize=18, fontname='DejaVu Sans',
                                    nodesep=0.25, ranksep=0.45) + '];',
        '  node [' + _attributes(style='filled,rounded', shape='box',
                                   fontname='DejaVu Sans', fontsize=10,
                                   color='#64748b', fontcolor='#172033') + '];',
        '  edge [' + _attributes(color='#94a3b8', arrowsize=0.65) + '];',
    ]
    for node_id in sorted(selected):
        name, kind = nodes[node_id]
        font = '#172033'
        width = 1.6 if name in planned or name in performed else 1.0
        label = name.replace(':', ':\n', 1) + f'\n[{kind.upper()}]'

        if kind == 'defense':
            default = defense_default.get(node_id, 'Disabled')
            if node_id in enabled:
                fill, border, font, width = '#7c3aed', '#4c1d95', '#ffffff', 2.4
                label = name.replace(':', ':\n', 1) + '\n[DEFENSE: ENABLED]'
            elif default.startswith('Bernoulli') and source == 'MAL defaults':
                fill, border = '#ede9fe', '#7c3aed'
                label = name.replace(':', ':\n', 1) + f'\n[DEFENSE: {default}]'
            else:
                fill, border, font = '#f5f3ff', '#c4b5fd', '#6b7280'
                label = name.replace(':', ':\n', 1) + '\n[DEFENSE: disabled]'
        elif name == entry_point:
            fill, border = '#dbeafe', '#2563eb'
        elif name in performed:
            fill, border = '#dcfce7', '#15803d'
        elif node_id in unreachable and name in planned:
            fill, border, width = '#fee2e2', '#dc2626', 2.2
            label += '\nBLOCKED by defence'
        elif name in planned:
            fill, border = '#ffedd5', '#c2410c'
        elif node_id in unreachable:
            fill, border = '#fef2f2', '#fca5a5'
            label += '\n(unreachable)'
        else:
            fill, border = '#f1f5f9', '#94a3b8'

        if name in auxiliary:
            label += ' (internal)'
        lines.append(f'  n{node_id} [' + _attributes(
            label=label, fillcolor=fill, color=border, fontcolor=font,
            shape='hexagon' if kind == 'defense' else 'box',
            style='filled,rounded,dashed' if name in auxiliary else 'filled,rounded',
            penwidth=width,
        ) + '];')

    for source_id, target in sorted(edges):
        if source_id not in selected or target not in selected:
            continue
        # All edges come from MAL; color does not imply a traversed edge.
        # Edges of enabled defences: red = blocks an AND step,
        # dashed = OR step (a defence cannot block an OR step in malsim).
        if source_id in enabled:
            if str(nodes[target][1]).lower() == 'and':
                style = ' [' + _attributes(color='#dc2626', penwidth=2.2) + ']'
            else:
                style = ' [' + _attributes(color='#a78bfa', style='dashed') + ']'
        else:
            style = ''
        lines.append(f'  n{source_id} -> n{target}{style};')

    legend = ('Blue: entry point | Green: performed | Orange: planned, not performed\n'
              'Red: planned step BLOCKED by an enabled defence | '
              'Light red: other step made unreachable by a defence\n'
              'Dark purple hexagon: defence ENABLED | Light purple hexagon: defence disabled\n'
              'Red arrow: enabled defence blocks an AND step | '
              'Dashed purple arrow: OR step, defence has no effect\n'
              'Dashed outline: internal step | Arrows: MAL dependencies')
    lines.append('  legend [' + _attributes(label=legend, shape='box',
                                               fillcolor='white', color='#cbd5e1') + '];')
    lines.append('}')

    dot_path = output_base.with_suffix('.dot')
    dot_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(f'[GRAPH] {dot_path}')
    dot = shutil.which('dot')
    if dot is None:
        print('[GRAPH WARNING] Install Graphviz: sudo apt install graphviz')
        return

    for fmt in ('svg', 'png'):
        output_path = output_base.with_suffix('.' + fmt)
        command = [dot, '-T' + fmt]
        if fmt == 'png':
            # Limit raster dimensions for large enterpriseLang graphs.
            command += ['-Gdpi=150', '-Gsize=30,30']
        command += [str(dot_path), '-o', str(output_path)]
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f'[GRAPH WARNING] Could not render {output_path}: '
                  f'{getattr(exc, "stderr", None) or exc}')
        else:
            print(f'[GRAPH] {output_path}')


def export_attack_graph_images(graph_snapshot, performed, entry_point,
                               attack_path, auxiliary_steps, scenario_name,
                               output_dir='attack_graphs', simulator=None):
    """Export the full MAL graph and a focused induced subgraph.

    The focused view includes expected/performed steps and directly linked
    defense and existence conditions. It is not a complete reachability model.
    Neither view invents edges or claims which individual dependency was used.

    Defence colours show which defences are on. Pass simulator=... to use the
    defences of the actual run (this also resolves Bernoulli defaults);
    without it the [Enabled]/[Disabled] defaults of the .mal files are used.
    Attack steps cut off by enabled defences are coloured red.
    """
    nodes, edges, *rest = graph_snapshot
    state = rest[0] if rest else {'defense_default': {}, 'existence': {}}
    planned = set(attack_path) | {entry_point}
    performed = set(performed)
    auxiliary = set(auxiliary_steps)

    enabled, impossible, source = _enabled_defenses(nodes, state, simulator)
    unreachable = _unreachable_nodes(nodes, edges, state, enabled, impossible)
    # Only attack steps (OR/AND) are coloured as unreachable, not conditions
    unreachable = {n for n in unreachable
                   if str(nodes[n][1]).lower() in ('or', 'and')}
    blocked_planned = sorted(nodes[n][0] for n in unreachable
                             if nodes[n][0] in planned)
    print(f'[GRAPH] Defence states from {source}: {len(enabled)} enabled; '
          f'{len(unreachable)} attack steps unreachable; '
          f'planned steps blocked: {blocked_planned or "none"}')

    focus = {node_id for node_id, (name, _) in nodes.items()
             if name in planned or name in performed}
    # Include direct prerequisite defense/existence nodes, but do not recursively
    # expand inherited enterpriseLang branches in the focused view.
    conditions = {'defense', 'exist', 'notexist'}
    focus |= {source_id for source_id, target in edges
              if target in focus and str(nodes[source_id][1]).lower() in conditions}

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    for suffix, selection, title, focused in (
        ('attack_graph', set(nodes), 'Complete MAL attack graph', False),
        ('scenario_graph', focus, 'Scenario-focused MAL subgraph', True),
    ):
        _render_graph(nodes, edges, selection, planned, performed, entry_point,
                      auxiliary, directory / f'{scenario_name}_{suffix}',
                      f'{scenario_name} | {title}', focused,
                      enabled, unreachable, state['defense_default'], source)
