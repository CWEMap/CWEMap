from __future__ import annotations
from collections import Counter
import numpy as np

def _node_text(g, n):
    a = g.nodes[n]
    return f"{a['node_type']} {a['normalized_entity']}"


def _edge_text(g, u, v, a):
    return f"{_node_text(g,u)} [REL] {a['relation']} [TAIL] {_node_text(g,v)}"


def _cos(encoder, a, b):
    return float(np.clip(encoder.similarity(a, b), -1.0, 1.0))


def _edge_pairs(g, u, v):
    return list(g.get_edge_data(u, v, default={}).values())


def _compatible_node(a, b):
    return a.get("phase") == b.get("phase") and a.get("node_type") == b.get("node_type")


def _compatible_edge(qe, re, encoder, threshold):
    return (qe.get("category") == re.get("category") and
            _cos(encoder, qe.get("relation", ""), re.get("relation", "")) >= threshold)


def _edge_options(qg, rg, node_map, encoder, threshold):
    candidates = []
    for qu, qv, qk, qa in qg.edges(keys=True, data=True):
        ru, rv = node_map[qu], node_map[qv]
        options = [(ru, rv, rk) for rk, ra in sorted(
            rg.get_edge_data(ru, rv, default={}).items(), key=lambda item: str(item[0]))
            if _compatible_edge(qa, ra, encoder, threshold)]
        if not options:
            return None
        candidates.append(((qu, qv, qk), options))
    return sorted(candidates, key=lambda item: (len(item[1]), str(item[0])))


def bounded_semantic_vf2(core_graph, ref_graph, encoder, threshold=.65, budget=3000):
    if budget <= 0:
        raise ValueError("search budget must be positive")
    qnodes = sorted(core_graph.nodes(), key=lambda n: (-core_graph.degree(n), n))
    def profile(graph, node, direction):
        edges = graph.out_edges(node, keys=True, data=True) if direction == "out" else graph.in_edges(node, keys=True, data=True)
        return Counter((a.get("category"), a.get("src_phase"), a.get("dst_phase")) for _, _, _, a in edges)
    qprofiles = {q: [profile(core_graph, q, d) for d in ("in", "out")] for q in qnodes}
    rprofiles = {r: [profile(ref_graph, r, d) for d in ("in", "out")] for r in ref_graph}
    candidates = {}
    for q in qnodes:
        candidates[q] = [r for r in sorted(ref_graph.nodes())
            if _compatible_node(core_graph.nodes[q], ref_graph.nodes[r])
            and all(all(rp[k] >= v for k, v in qp.items()) for qp, rp in zip(qprofiles[q], rprofiles[r]))]
    mappings = []
    node_map, used_nodes = {}, set()
    node_attempts = edge_attempts = 0
    exhausted = False

    def charge(edge=False):
        nonlocal node_attempts, edge_attempts, exhausted
        if node_attempts + edge_attempts >= budget:
            exhausted = True
            return False
        if edge:
            edge_attempts += 1
        else:
            node_attempts += 1
        return True

    def feasible(q, r):
        for qprev, rprev in list(node_map.items()) + [(q, r)]:
            for src, dst, rs, rd in ((qprev, q, rprev, r), (q, qprev, r, rprev)):
                redges = _edge_pairs(ref_graph, rs, rd)
                for qe in _edge_pairs(core_graph, src, dst):
                    if not any(_compatible_edge(qe, re, encoder, threshold) for re in redges):
                        return False
        return True

    def complete_edges():
        pairs = _edge_options(core_graph, ref_graph, node_map, encoder, threshold)
        if pairs is None:
            return
        if not pairs:
            mappings.append({"nodes": dict(node_map), "edges": {}})
            return
        edge_map, used = {}, set()
        stack = [iter(pairs[0][1])]
        while stack and not exhausted:
            depth = len(stack) - 1
            qe = pairs[depth][0]
            if qe in edge_map:
                used.remove(edge_map.pop(qe))
            re = next(stack[-1], None)
            if re is None:
                stack.pop()
                continue
            if not charge(edge=True):
                break
            if re in used:
                continue
            edge_map[qe] = re
            used.add(re)
            if depth + 1 == len(pairs):
                mappings.append({"nodes": dict(node_map), "edges": dict(edge_map)})
            else:
                stack.append(iter(pairs[depth + 1][1]))

    if qnodes and all(candidates.values()):
        stack = [iter(candidates[qnodes[0]])]
        while stack and not exhausted:
            depth = len(stack) - 1
            q = qnodes[depth]
            if q in node_map:
                used_nodes.remove(node_map.pop(q))
            r = next(stack[-1], None)
            if r is None:
                stack.pop()
                continue
            if not charge():
                break
            if r in used_nodes or not feasible(q, r):
                continue
            node_map[q] = r
            used_nodes.add(r)
            if depth + 1 == len(qnodes):
                complete_edges()
            else:
                stack.append(iter(candidates[qnodes[depth + 1]]))
    status = "BUDGET_EXHAUSTED" if exhausted else ("MATCHED" if mappings else "NO_MATCH")
    return mappings, {"status": status, "attempted_node_assignments": node_attempts,
                      "attempted_edge_assignments": edge_attempts,
                      "attempted_assignments": node_attempts + edge_attempts,
                      "mapping_count": len(mappings), "budget": int(budget),
                      "budget_exhausted": exhausted}


def nerp_score(qg, rg, mapping, encoder, lambda_weight=0.5):
    node_map = mapping["nodes"]
    edge_map = mapping["edges"]
    if set(node_map) != set(qg.nodes()) or set(edge_map) != {(u,v,k) for u,v,k,_ in qg.edges(keys=True, data=True)}:
        raise ValueError("NERP requires a complete target-core mapping")
    if len(set(node_map.values())) != len(node_map) or len(set(edge_map.values())) != len(edge_map):
        raise ValueError("NERP requires injective node and edge-instance mappings")
    node_scores = [_cos(encoder, _node_text(qg, q), _node_text(rg, r))
                   for q, r in node_map.items()]
    edge_scores = []
    for qedge, redge in mapping["edges"].items():
        qu, qv, qk = qedge
        ru, rv, rk = redge
        qa = qg.get_edge_data(qu, qv)[qk]
        ra = rg.get_edge_data(ru, rv)[rk]
        edge_scores.append(_cos(encoder, _edge_text(qg, qu, qv, qa),
                                _edge_text(rg, ru, rv, ra)))
    if not node_scores:
        raise ValueError("NERP requires a nonempty target core")
    detail = {
        "node_similarity_mean": float(np.mean(node_scores)),
        "edge_similarity_mean": float(np.mean(edge_scores)) if edge_scores else None,
        "matched_nodes": len(node_scores), "matched_edges": len(edge_scores),
    }
    return nerp_weighted_score(detail, lambda_weight), {**detail, "lambda": float(lambda_weight)}


def nerp_weighted_score(detail, lambda_weight):
    weight = float(lambda_weight)
    if not 0.0 <= weight <= 1.0:
        raise ValueError("NERP lambda must lie in [0,1]")
    node_mean = detail["node_similarity_mean"]
    edge_mean = detail["edge_similarity_mean"]
    return float(node_mean if edge_mean is None else weight * node_mean + (1.0 - weight) * edge_mean)
