# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks a kubectl-deadlines JSON report against the planted ground truth (manifests.py truth) and the workloads'
own measurements (the last JSON line each pod printed).

usage: check.py <scenario> <namespace> <report.json> <apps.json>
apps.json maps a Deployment name to the list of its pods' last measurement lines (run.sh collects them).
Exit status 1 when any check fails."""

import json
import re
import sys

from manifests import TRUTH


def dur_ms(s):
    """Go time.Duration strings: 1.5s, 250.3ms, 900µs, 1m2s."""
    total = 0.0
    for v, u in re.findall(r"([0-9.]+)(h|m(?!s)|s|ms|µs|us|ns)", s):
        total += float(v) * {"h": 3.6e6, "m": 6e4, "s": 1e3, "ms": 1, "µs": 1e-3, "us": 1e-3, "ns": 1e-6}[u]
    return total


def main():
    scenario, ns, report_path, apps_path = sys.argv[1:5]
    truth = TRUTH[scenario]
    rep = json.load(open(report_path))
    apps = json.load(open(apps_path))
    edges = {}
    for e in rep.get("edges") or []:
        k = e["edge"]
        edges[(k["Caller"], k["Callee"], k["Port"])] = e
    results = []

    def check(name, ok, detail):
        results.append((ok, name, detail))

    def key(label):
        caller, rest = label.split("→")
        callee, port = rest.rsplit(":", 1)
        return (f"{ns}/Deployment/{caller}", f"{ns}/svc/{callee}", int(port))

    def edge(label):
        return edges.get(key(label))

    # Session health: every node covered, a final summary, no lost lines.
    for node, status in (rep.get("nodes") or {}).items():
        check(f"node {node} fully covered", status == "ok", status)

    for label, t in truth.get("timeouts", {}).items():
        e = edge(label)
        if e is None:
            check(f"timeout {label}", False, "edge missing from the report")
            continue
        modes = [dur_ms(m["t"]) for m in e.get("timeouts") or []]
        tol = max(0.05 * t, 5)
        ok = any(abs(m - t) <= tol for m in modes)
        check(f"timeout {label} = {t} ms ± {tol:g}", ok, f"inferred {modes or e.get('timeout_note')}, "
              f"{e['abandonments']} abandonments of {e['requests']}")

    for label in truth.get("inversions", []):
        e = edge(label) or {}
        v = [(i["verdict"], i["surv"], i["lo"], i["hi"]) for i in e.get("inversion") or []]
        check(f"inversion reported {label}", any(x[0] == "inversion" for x in v), str(v or "no inversion test"))
    for label in truth.get("no_inversion", []):
        e = edge(label) or {}
        v = [(i["verdict"], i["surv"], i["lo"], i["hi"]) for i in e.get("inversion") or []]
        check(f"no inversion {label}", bool(v) and all(x[0] == "no inversion" for x in v), str(v or "no test"))
    for label in truth.get("no_timeout", []):
        e = edge(label) or {}
        check(f"no timeout inferred {label}", not e.get("timeouts") and not e.get("inversion"),
              f"{e.get('timeouts')} {e.get('timeout_note')}")

    budget = rep.get("budget") or []
    possible = [(b["inbound"], b["outbound"], b["verdict"], b["t_in"], b["t_out"]) for b in budget
                if b["verdict"].startswith("possible")]
    want = []
    for a, b in truth.get("budget", []):
        want.append((key(a), key(b)))
        found = [p for p in possible if (p[0]["Caller"], p[0]["Callee"], p[0]["Port"]) == key(a)
                 and (p[1]["Caller"], p[1]["Callee"], p[1]["Port"]) == key(b)]
        check(f"budget violation {a} then {b}", any(p[2] == "possible" for p in found), str(found or "not reported"))
    extra = [p for p in possible if ((p[0]["Caller"], p[0]["Callee"], p[0]["Port"]),
                                     (p[1]["Caller"], p[1]["Callee"], p[1]["Port"])) not in want]
    check("no unplanted budget violation", not extra, str(extra))

    keeps = "callee keeps working after its caller leaves"
    for label in truth.get("keeps_working", []):
        e = edge(label) or {}
        v = (e.get("caller_left") or {}).get("verdict")
        check(f"caller-left verdict {label}: keeps working", v == keeps, str(v))
    for label in truth.get("stops", []):
        e = edge(label) or {}
        v = (e.get("caller_left") or {}).get("verdict")
        check(f"caller-left verdict {label}: stops", v is not None and v.startswith("callee stops"), str(v))

    for label, why in truth.get("not_covered", {}).items():
        e = edge(label)
        measured = e is not None and (e.get("timeouts") or e.get("inversion") or e.get("abandonments"))
        check(f"not covered {label} ({why})", not measured, "measured as HTTP/1" if measured else "absent or unmeasured")
    cov = rep.get("coverage") or {}
    if any(w == "http2" for w in truth.get("not_covered", {}).values()):
        check("coverage counts gRPC as h2", cov.get("not_covered_h2", 0) > 0, f"not_covered_h2={cov.get('not_covered_h2')}")
    if any(w == "alpn" for w in truth.get("not_covered", {}).values()):
        n = sum(v for k, v in cov.items() if k.startswith("not_covered_h2_selection") or k == "not_covered_h2")
        check("coverage counts TLS with h2 in ALPN", n > 0, f"{ {k: v for k, v in cov.items() if 'h2' in k} }")
    # An adopted HTTP/1.1 connection loses its first exchanges at each end, and a caller that reconnects after a
    # timeout dials new ones: a few percent of an edge's requests at the scenario's rates.
    max_unknown = 0.1
    for label in truth.get("measured", []):
        e = edge(label) or {}
        u = e.get("protocol_unknown_share", 0)
        check(f"measured, not unknown: {label}", e.get("requests", 0) > 0 and u <= max_unknown,
              f"unknown share {u:.3f}, {e.get('requests')} requests")
    if truth.get("measured"):
        check("coverage counts adopted connections decided as HTTP/1.x", cov.get("adopted_http1", 0) > 0,
              f"adopted={cov.get('adopted')} adopted_http1={cov.get('adopted_http1')}")
    for label in truth.get("no_caller_left", []):
        e = edge(label) or {}
        lf = e.get("caller_left") or {}
        check(f"no caller-left finding {label}", lf.get("share", 0) < 0.001,
              f"{lf.get('share')} {lf.get('verdict')}; {e.get('requests')} requests")

    # Time to respond: the report's p50 (caller side) against the caller's own p50 of completed requests.
    # A caller that logs no client measurements (a server calling on) is compared with its callee's own.
    for label in truth.get("timeouts", {}) | {k: 0 for k in truth.get("no_timeout", [])}:
        e = edge(label)
        caller = label.split("→")[0]
        callee = label.split("→")[1].split(":")[0]
        if caller not in apps and callee not in apps:
            continue
        own = [p["ok"]["p50_ms"] for p in apps.get(caller, []) if p.get("ok")]
        if not own:
            own = [p["served"]["p50_ms"] for p in apps.get(callee, []) if p.get("served")]
        if e is None or not e.get("p50") or not own:
            check(f"p50 {label} within 10% of the caller's own", False, f"report {e and e.get('p50')}, own {own}")
            continue
        mine = sum(own) / len(own)
        got = dur_ms(e["p50"])
        check(f"p50 {label} within 10% of the caller's own", abs(got - mine) <= 0.10 * mine,
              f"report {got:.1f} ms, caller {mine:.1f} ms")

    # Time to respond against the callee's own measurement (the design's criterion), for callees with one caller.
    for callee, svc in truth.get("callee_stats", {}).items():
        name, port = svc.rsplit(":", 1)
        es = [e for k, e in edges.items() if k[1] == f"{ns}/svc/{name}" and k[2] == int(port) and e.get("p50")]
        own = [p["served"]["p50_ms"] for p in apps.get(callee, []) if p.get("served")]
        if len(es) != 1 or not own:
            check(f"p50 into {svc} within 10% of the callee's own", False, f"{len(es)} caller edges, own {own}")
            continue
        mine, got = sum(own) / len(own), dur_ms(es[0]["p50"])
        check(f"p50 into {svc} within 10% of the callee's own", abs(got - mine) <= 0.10 * mine,
              f"report {got:.1f} ms, callee {mine:.1f} ms")

    fails = [r for r in results if not r[0]]
    for ok, name, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    print(f"\n{len(results) - len(fails)}/{len(results)} checks passed for {scenario} in {ns}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
