"""Self-contained HTML report in the frosted-glass style. No external requests of any kind."""

from __future__ import annotations

import html
import json
from collections import Counter

from . import __version__
from .audit import RULES, Finding
from .escalation import ADMIN, EscalationResult, techniques
from .evaluator import Decision


def _short(node: str) -> str:
    return "ADMIN" if node == ADMIN else node


def escalation_svg(res: EscalationResult, max_paths: int = 40) -> str:
    """Layered left-to-right graph of the shortest paths: start, hops, ADMIN."""
    paths = res.paths[:max_paths]
    admins = {p.edges[-1].dst for p in paths} - {ADMIN}
    if not paths:
        return '<p class="note">No escalation path to admin was found.</p>'
    depth: dict[str, int] = {}
    edges: dict[tuple[str, str], set[str]] = {}
    for p in paths:
        depth.setdefault(p.start, 0)
        for i, e in enumerate(p.edges, 1):
            if e.dst != ADMIN:
                depth[e.dst] = max(depth.get(e.dst, 0), i)
            edges.setdefault((e.src, e.dst), set()).add(e.technique)
    max_d = max(depth.values(), default=0) + 1
    depth[ADMIN] = max_d
    cols: dict[int, list[str]] = {}
    for n, d in sorted(depth.items(), key=lambda x: (x[1], x[0])):
        cols.setdefault(d, []).append(n)
    row_h, col_w, node_w, node_h, pad = 30, 290, 210, 22, 20
    height = max(len(v) for v in cols.values()) * row_h + 2 * pad
    width = (max_d + 1) * col_w + pad
    pos: dict[str, tuple[float, float]] = {}
    for d in sorted(cols, reverse=True):
        nodes = cols[d]
        if d < max_d:
            # order by where each node's first edge lands, so curves rarely cross
            first = {e_src: dst for (e_src, dst) in edges}
            nodes.sort(key=lambda n: (pos.get(first.get(n, ""), (0, 0))[1], n))
        offset = (height - len(nodes) * row_h) / 2
        for i, n in enumerate(nodes):
            pos[n] = (pad + d * col_w, offset + i * row_h + 4)
    out = [f'<svg class="graph" viewBox="0 0 {width} {height}" role="img" '
           f'aria-label="Escalation paths from {len(paths)} principals to admin" xmlns="http://www.w3.org/2000/svg">',
           '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
           'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="var(--ink-2)"/></marker></defs>']
    for (src, dst), techs in sorted(edges.items()):
        x1, y1 = pos[src]
        x2, y2 = pos[dst]
        sx, sy, ex, ey = x1 + node_w, y1 + node_h / 2, x2 - 4, y2 + node_h / 2
        mx = (sx + ex) / 2
        label = ", ".join(sorted(techs))
        names = "; ".join(f"{t}: {techniques()[t]['name']}" for t in sorted(techs))
        out.append(f'<g class="edge"><title>{html.escape(_short(src))} to {html.escape(_short(dst))}: '
                   f'{html.escape(names)}</title>'
                   f'<path d="M{sx:.0f},{sy:.0f} C{mx:.0f},{sy:.0f} {mx:.0f},{ey:.0f} {ex:.0f},{ey:.0f}" '
                   f'fill="none" stroke="var(--ink-3)" stroke-width="1.4" marker-end="url(#arr)"/>'
                   f'<text x="{sx + 6:.0f}" y="{sy - 4:.0f}" class="elabel">{html.escape(label)}</text></g>')
    for n, (x, y) in pos.items():
        cls = "admin" if n == ADMIN else ("start" if depth[n] == 0 else "mid")
        if n in admins:
            cls = "mid admin-eq"
        out.append(f'<g class="node {cls}"><title>{html.escape(_short(n))}</title>'
                   f'<rect x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="11"/>'
                   f'<text x="{x + 10}" y="{y + 15}">{html.escape(_short(n)[:30])}</text></g>')
    out.append("</svg>")
    return "".join(out)


def _decision_compact(d: Decision) -> dict:
    return {"ok": d.allowed, "label": d.label, "layer": d.layer,
            "steps": [[s.layer, s.outcome, s.detail, [h.label() for h in s.hits]] for s in d.steps]}


def render(title: str, source: str, findings: list[Finding], esc: EscalationResult | None,
           ask: dict | None, notes: list[str], synthetic: bool) -> str:
    counts = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    data = {
        "title": title,
        "source": source,
        "synthetic": synthetic,
        "version": __version__,
        "counts": counts,
        "rules": {rid: {"name": r.name, "title": r.title, "severity": r.severity, "fix": r.fix,
                        "heuristic": r.heuristic, "count": by_rule.get(rid, 0)} for rid, r in RULES.items()},
        "findings": [f.to_dict() for f in findings],
        "paths": [p.to_dict() for p in esc.paths] if esc else [],
        "admins": esc.admins if esc else [],
        "ask": ask or {"principals": [], "requests": [], "decisions": {}},
        "notes": notes,
    }
    payload = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    svg = escalation_svg(esc) if esc else '<p class="note">Escalation analysis needs an account model.</p>'
    return (_TEMPLATE.replace("__TITLE__", html.escape(title))
            .replace("__SOURCE__", html.escape(source))
            .replace("__SVG__", svg)
            .replace("__DATA__", payload))


def build_ask(model, principals: list[str], requests: list[tuple[str, str]], account_request) -> dict:
    decisions: dict[str, list] = {}
    for node in principals:
        row = []
        for action, resource in requests:
            pair = []
            for mfa in (False, True):
                ctx = {"aws:SecureTransport": "true", "aws:MultiFactorAuthPresent": "true" if mfa else "false"}
                pair.append(_decision_compact(account_request(model, node, action, resource, ctx)))
            row.append(pair)
        decisions[node] = row
    return {"principals": principals, "requests": [{"action": a, "resource": r} for a, r in requests],
            "decisions": decisions}


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>IAM Policy Lab</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c; --steel: #8d8a86; --steel-2: #c9c4bd;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #c8452c; --good: #17805f; --good-bg: rgba(31, 154, 114, .14); --bad: #a8321c; --bad-bg: rgba(226, 88, 58, .16); --warn: #8f5806; --warn-bg: rgba(200, 130, 20, .16);
  --solid: #2a2019; --solid-fg: #fbf5ee;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SFMono-Regular", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --steel: #3d3935; --steel-2: #5a544d;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --steel: #3d3935; --steel-2: #5a544d;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }
* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .vault { right: 11%; top: 12%; width: 20vw; max-width: 260px; aspect-ratio: 1; border-radius: 50%;
  background: radial-gradient(circle, var(--steel-2) 0 14%, var(--steel) 15% 18%, transparent 19%), repeating-conic-gradient(var(--steel) 0 8deg, var(--steel-2) 8deg 30deg), var(--steel);
  box-shadow: inset 0 0 0 10px var(--steel), inset 0 0 0 16px var(--steel-2), 0 10px 30px rgba(0,0,0,.25); opacity: .85 }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }
.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }
.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis; max-width: 460px; margin: 0 auto }
.chip, .theme { font: inherit; font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 0 }
.theme { cursor: pointer }
.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; font-family: Georgia, "Times New Roman", serif }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
.view.still { animation: none }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }
.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 30px; font-weight: 500 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .8 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.good { background: var(--good-bg); color: var(--good) } .pill.bad { background: var(--bad-bg); color: var(--bad) }
.pill.warn { background: var(--warn-bg); color: var(--warn) } .pill.flat { background: var(--card); color: var(--ink-2) }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600 }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.fc { display: grid; grid-template-columns: minmax(120px, 230px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 6px; align-items: center }
.fc .name { font-size: 13px } .fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.ftrack { position: relative; height: 22px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 9px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c); min-width: 2px }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
td code, .mono { font-family: var(--f-num); font-size: 12px; word-break: break-all }
.scroll { overflow-x: auto } .scroll table { min-width: 640px }
.filters { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px }
.filters button, .seg button { font: inherit; font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); cursor: pointer }
.filters button[aria-pressed="true"], .seg button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.graph { width: 100%; height: auto; min-width: 760px }
.graph .node rect { fill: var(--card-hi); stroke: var(--glass-edge) }
.graph .node.start rect { fill: var(--card-hi); stroke: var(--ink-3) }
.graph .node.admin rect { fill: var(--bad); stroke: none }
.graph .node.admin text { fill: #fff; font-weight: 700 }
.graph .node.admin-eq rect { fill: var(--solidcard); stroke: var(--bad); stroke-width: 1.5 }
.graph .node.start rect, .graph .node.mid rect { fill: var(--solidcard) }
.rulecell { white-space: nowrap }
.graph text { font: 11px var(--f-num); fill: var(--ink) }
.graph .elabel { font-size: 10px; fill: var(--ink-2) }
.graph .edge:hover path { stroke: var(--me); stroke-width: 2.4 }
.ask { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr)); gap: 10px; align-items: end; margin-bottom: 14px }
label { font-size: 12px; color: var(--ink-2); display: flex; flex-direction: column; gap: 4px }
select { font: inherit; font-size: 13px; padding: 8px 10px; border-radius: 12px; border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink); max-width: 100% }
.verdict { font-size: 26px; font-weight: 600; font-family: Georgia, serif }
.verdict.ok { color: var(--good) } .verdict.no { color: var(--bad) }
.steps { margin: 0; padding-left: 22px; display: flex; flex-direction: column; gap: 8px }
.steps li span { font-family: var(--f-num); font-size: 11px; padding: 1px 6px; border-radius: 6px; background: var(--card); margin-right: 6px }
.steps ul { margin: 4px 0 0; padding-left: 18px; font-family: var(--f-num); font-size: 11.5px; color: var(--ink-2) }
.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, select:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }
ul.plain { margin: 0; padding-left: 18px } ul.plain li { margin-bottom: 6px }
@media (prefers-reduced-motion: reduce) { .view { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .name { grid-column: 1 / -1 } .tile .big { font-size: 24px } .dock button { padding: 9px 10px; font-size: 12.5px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="vault"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>IAM</b><span>IAM Policy Lab</span></div>
    <div class="mid">__TITLE__</div>
    <span class="chip mono">__SOURCE__</span>
    <button class="theme" type="button" id="theme" aria-label="Switch light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="paths">Escalation</button>
  <button type="button" data-view="ask">Is it allowed?</button>
  <button type="button" data-view="about">About</button>
</nav>
<template id="svg">__SVG__</template>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const SEV = ["critical", "high", "medium", "low"];
const sevPill = s => `<span class="pill ${s === "critical" || s === "high" ? "bad" : s === "medium" ? "warn" : "good"}">${esc(s)}</span>`;
const total = D.findings.length, crit = (D.counts.critical || 0) + (D.counts.high || 0);
let sevFilter = "all", askState = {p: 0, r: 0, mfa: 0};

function overview() {
  const rules = Object.entries(D.rules).filter(([, r]) => r.count > 0);
  const max = Math.max(1, ...rules.map(([, r]) => r.count));
  return `<div class="head"><div><h1>What this account lets people do</h1>
    <p class="sub">Static audit, escalation paths and request checks for ${esc(D.source)}. Everything was computed offline from JSON; nothing was sent to AWS.${D.synthetic ? " The data is synthetic." : ""}</p></div>
    <span class="tag">v${esc(D.version)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Findings</span><span class="big num">${total}</span><span class="note">${SEV.map(s => `${D.counts[s] || 0} ${s}`).join(" / ")}</span></div>
    <div class="card lift tile"><span class="lbl">Critical or high</span><span class="big num">${crit}</span>${crit ? sevPill("high") : '<span class="pill good">none</span>'}</div>
    <div class="card lift tile"><span class="lbl">Principals with a path to admin</span><span class="big num">${D.paths.length}</span><span class="pill ${D.paths.length ? "bad" : "good"}">${D.paths.length ? "escalation" : "none found"}</span></div>
    <div class="card lift tile"><span class="lbl">Admin-equivalent principals</span><span class="big num">${D.admins.length}</span><span class="pill flat">by evaluation</span></div>
  </div>
  <section class="card panel-card"><h2>Findings by rule</h2>
    <div class="fc">${rules.map(([id, r]) => `<div class="name">${esc(id)} ${esc(r.name)}<small>${esc(r.title)}${r.heuristic ? " (heuristic)" : ""}</small></div>
      <div class="ftrack"><i class="fill" style="width:${(r.count / max * 100).toFixed(1)}%;--c:${r.severity === "critical" || r.severity === "high" ? "var(--me)" : "var(--warn)"}"></i></div>
      <div class="num">${r.count}</div>`).join("") || '<p class="note">No findings.</p>'}</div></section>
  <section class="card panel-card solid-read"><h2>Shortest escalation paths</h2>${D.paths.slice(0, 8).map(p => `<div class="mono">${esc(p.start)} ${p.hops.map(h => `&rarr; [${esc(h.technique)}] ${esc(h.to)}`).join(" ")}</div>`).join("") || '<p class="note">None found.</p>'}
    ${D.paths.length > 8 ? `<p class="note">and ${D.paths.length - 8} more in the Escalation view.</p>` : ""}</section>`;
}

function findings() {
  const rows = D.findings.filter(f => sevFilter === "all" || f.severity === sevFilter);
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Each rule has an id, a severity and a fix. Heuristic rules are marked; treat them as prompts to look, not verdicts.</p></div></div>
  <div class="filters" role="group" aria-label="Filter by severity">${["all", ...SEV].map(s => `<button type="button" data-sev="${s}" aria-pressed="${s === sevFilter}">${s} (${s === "all" ? total : (D.counts[s] || 0)})</button>`).join("")}</div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Where</th><th>Fix</th></tr></thead><tbody>
  ${rows.map(f => `<tr><td>${sevPill(f.severity)}</td><td class="mono rulecell">${esc(f.rule_id)}<br><span class="note">${esc(f.rule)}</span>${f.heuristic ? "<br><em>heuristic</em>" : ""}</td><td>${esc(f.message)}</td>
    <td><code>${esc(f.locator)}${f.statement != null ? " #" + f.statement : ""}</code><br><span class="note">${esc(f.source)}${f.line ? ":" + f.line : ""}</span></td><td>${esc(f.fix)}</td></tr>`).join("") || '<tr><td colspan="5">No findings.</td></tr>'}
  </tbody></table></div></section>`;
}

function paths() {
  return `<div class="head"><div><h1>Escalation paths</h1><p class="sub">Shortest route from each non-admin principal to admin, using a small model of publicly documented techniques. Each edge was checked with the evaluator, so denies, boundaries, SCPs and trust policies count. Hover an edge for the technique.</p></div></div>
  <section class="card panel-card"><div class="scroll">${document.getElementById("svg").innerHTML}</div></section>
  <section class="card panel-card solid-read"><h2>Paths</h2><div class="scroll"><table><thead><tr><th>Start</th><th>Hops</th></tr></thead><tbody>
  ${D.paths.map(p => `<tr><td class="mono">${esc(p.start)}</td><td>${p.hops.map(h => `<div><span class="pill flat">${esc(h.technique)}</span> ${esc(h.name)}: <span class="mono">${esc(h.detail)}</span> &rarr; <b class="mono">${esc(h.to)}</b> <span class="note">(${esc(h.source_ref)})</span></div>`).join("")}</td></tr>`).join("") || '<tr><td colspan="2">None found.</td></tr>'}
  </tbody></table></div></section>`;
}

function ask() {
  const A = D.ask;
  if (!A.principals.length) return `<div class="head"><div><h1>Is this request allowed?</h1><p class="sub">No precomputed requests in this report.</p></div></div>`;
  const d = A.decisions[A.principals[askState.p]][askState.r][askState.mfa];
  const req = A.requests[askState.r];
  return `<div class="head"><div><h1>Is this request allowed?</h1><p class="sub">Pick a principal and a request. Answers were computed by the same Python evaluator, step by step, when this report was built.</p></div></div>
  <section class="card panel-card"><div class="ask">
    <label>Principal<select id="ap">${A.principals.map((p, i) => `<option value="${i}" ${i === askState.p ? "selected" : ""}>${esc(p)}</option>`).join("")}</select></label>
    <label>Request<select id="ar">${A.requests.map((r, i) => `<option value="${i}" ${i === askState.r ? "selected" : ""}>${esc(r.action)} on ${esc(r.resource)}</option>`).join("")}</select></label>
    <label>Context<span class="seg" role="group" aria-label="MFA"><button type="button" data-mfa="0" aria-pressed="${askState.mfa === 0}">no MFA</button> <button type="button" data-mfa="1" aria-pressed="${askState.mfa === 1}">MFA present</button></span></label>
  </div>
  <div class="verdict ${d.ok ? "ok" : "no"}">${esc(d.label)}</div><p class="note">Decided at: ${esc(d.layer)}. Request: <span class="mono">${esc(req.action)}</span> on <span class="mono">${esc(req.resource)}</span>.</p></section>
  <section class="card panel-card solid-read"><h2>How it was decided</h2><ol class="steps">${d.steps.map(s => `<li><span>${esc(s[0])}</span><b>${esc(s[1])}</b>: ${esc(s[2])}${s[3].length ? `<ul>${s[3].map(h => `<li>${esc(h)}</li>`).join("")}</ul>` : ""}</li>`).join("")}</ol></section>`;
}

function about() {
  return `<div class="head"><div><h1>About this report</h1><p class="sub">What the numbers mean and where they stop.</p></div></div>
  <div class="grid2"><section class="card panel-card solid-read"><h2>Notes</h2><ul class="plain">${D.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul></section>
  <section class="card panel-card solid-read"><h2>Rules</h2><ul class="plain">${Object.entries(D.rules).map(([id, r]) => `<li><b class="mono">${esc(id)}</b> ${esc(r.title)} (${esc(r.severity)}${r.heuristic ? ", heuristic" : ""}). ${esc(r.fix)}</li>`).join("")}</ul></section></div>`;
}

const VIEWS = {overview, findings, paths, ask, about};
let current = "overview", first = true;
function show(name, keepHash) {
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view${first ? " still" : ""}">${VIEWS[current]()}</div>`;
  first = false;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} }
}
stage.addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.dataset.sev) { sevFilter = b.dataset.sev; show("findings", true) }
  if (b.dataset.mfa) { askState.mfa = +b.dataset.mfa; show("ask", true) }
});
stage.addEventListener("change", e => {
  if (e.target.id === "ap") { askState.p = +e.target.value; show("ask", true) }
  if (e.target.id === "ar") { askState.r = +e.target.value; show("ask", true) }
});
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
document.getElementById("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
});
addEventListener("hashchange", () => show(location.hash.slice(1), true));
const q = new URLSearchParams(location.search);
if (q.get("theme")) document.documentElement.dataset.theme = q.get("theme");
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
