"""Report rendering (JSON / Markdown / HTML / SARIF) and scan diffing."""
from __future__ import annotations

import html
import json
from collections import Counter

from .models import SEV_RANK, SEVERITIES


def to_json(result: dict) -> str:
    return json.dumps(result, indent=2)


def summary(result: dict) -> Counter:
    return Counter(f["severity"] for f in result["findings"])


def to_markdown(result: dict, diff: dict | None = None) -> str:
    c = summary(result)
    L = ["# Attack Surface Report", "",
         f"- Started: {result['started']}", f"- Finished: {result['finished']}",
         f"- Scope: {', '.join(result['scope'])}",
         *([f"- System: {result['system'].get('hostname')} "
            f"({result['system'].get('distro') or result['system'].get('system')}, "
            f"kernel {result['system'].get('release')})"]
           if result.get("system") else []),
         f"- Hosts: {len(result['hosts'])} | Subdomains: {len(result['subdomains'])}"
         f" | Open ports: {len(result['open_ports'])}", "",
         "## Findings by severity", "",
         "| Severity | Count |", "|---|---|"]
    for s in reversed(SEVERITIES):
        L.append(f"| {s} | {c.get(s, 0)} |")
    if result.get("suppressed"):
        L += ["", f"_{len(result['suppressed'])} finding(s) suppressed by the ignore "
              "file (not counted above):_"]
        L += [f"- [{f['severity']}] {f['target']}: {f['title']}"
              for f in result["suppressed"]]
    if diff:
        L += ["", "## Changes since previous scan", "",
              f"- New findings: {len(diff['new_findings'])}",
              f"- Resolved findings: {len(diff['resolved_findings'])}",
              f"- New open ports: {', '.join(diff['new_ports']) or 'none'}",
              f"- Closed ports: {', '.join(diff['closed_ports']) or 'none'}",
              f"- New subdomains: {', '.join(diff['new_subdomains']) or 'none'}"]
        for f in diff["new_findings"]:
            L.append(f"  - **NEW** [{f['severity']}] {f['target']}: {f['title']}")
    L += ["", "## Open ports", "", "| Host | Port | Service | Banner |", "|---|---|---|---|"]
    for p in result["open_ports"]:
        L.append(f"| {p['host']} | {p['port']} | {p['service']} | "
                 f"{p['banner'].replace('|', '/')[:60]} |")
    L += ["", "## Findings", ""]
    for f in result["findings"]:
        L += [f"### [{f['severity'].upper()}] {f['title']}",
              f"- Target: `{f['target']}`", f"- Check: `{f['check']}`"]
        if f["detail"]:
            L.append(f"- Detail: {f['detail']}")
        if f["remediation"]:
            L.append(f"- Remediation: {f['remediation']}")
        L.append("")
    if result["errors"]:
        L += ["## Errors", ""] + [f"- {e}" for e in result["errors"]]
    if result.get("notes"):
        L += ["", "## Notes", ""] + [f"- {n}" for n in result["notes"]]
    return "\n".join(L)


_COLORS = {"critical": "#7a0019", "high": "#c0392b", "medium": "#d68910",
           "low": "#2471a3", "info": "#707b7c"}


def to_html(result: dict, diff: dict | None = None) -> str:
    e = html.escape
    c = summary(result)
    chips = "".join(
        f'<span class="chip" style="background:{_COLORS[s]}">{s}: {c.get(s, 0)}</span>'
        for s in reversed(SEVERITIES))
    rows = "".join(
        f"<tr><td style='color:{_COLORS[f['severity']]};font-weight:600'>"
        f"{e(f['severity'])}</td><td>{e(f['target'])}</td><td>{e(f['title'])}</td>"
        f"<td>{e(f['remediation'])}</td></tr>" for f in result["findings"])
    ports = "".join(
        f"<tr><td>{e(p['host'])}</td><td>{p['port']}</td><td>{e(p['service'])}</td>"
        f"<td>{e(p['banner'][:80])}</td></tr>" for p in result["open_ports"])
    d = ""
    if diff:
        d = (f"<h2>Changes</h2><p>New findings: {len(diff['new_findings'])}, "
             f"resolved: {len(diff['resolved_findings'])}, new ports: "
             f"{e(', '.join(diff['new_ports']) or 'none')}</p>")
    return f"""<!doctype html><meta charset=utf-8><title>Attack Surface Report</title>
<style>body{{font:14px system-ui;margin:2rem;max-width:1100px}}
table{{border-collapse:collapse;width:100%;margin-bottom:2rem}}
td,th{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f4f6f7}}.chip{{color:#fff;padding:3px 10px;border-radius:12px;margin-right:6px}}</style>
<h1>Attack Surface Report</h1>
<p>Scope: {e(', '.join(result['scope']))}<br>{e(_sysline(result))}{e(result['started'])} &rarr; {e(result['finished'])}</p>
<p>{chips}</p>{d}{_sup(result)}
<h2>Findings</h2><table><tr><th>Severity</th><th>Target</th><th>Issue</th><th>Remediation</th></tr>{rows}</table>
<h2>Open ports</h2><table><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th></tr>{ports}</table>"""


def _sup(result: dict) -> str:
    n = len(result.get("suppressed") or [])
    return f"<p><i>{n} finding(s) suppressed by the ignore file.</i></p>" if n else ""


def _sysline(result: dict) -> str:
    s = result.get("system")
    if not s:
        return ""
    return f"System: {s.get('hostname')} ({s.get('distro') or s.get('system')})  "


_SARIF_LVL = {"critical": "error", "high": "error", "medium": "warning",
              "low": "note", "info": "note"}


def to_sarif(result: dict) -> str:
    rules, seen = [], set()
    for f in result["findings"]:
        if f["check"] not in seen:
            seen.add(f["check"])
            rules.append({"id": f["check"], "shortDescription": {"text": f["title"]}})
    results = [{
        "ruleId": f["check"], "level": _SARIF_LVL[f["severity"]],
        "message": {"text": f"{f['title']} ({f['target']}). {f['remediation']}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["target"]}}}],
        "partialFingerprints": {"asm/v1": f["fingerprint"]},
    } for f in result["findings"]]
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "asm-scanner", "rules": rules}},
                  "results": results}]}, indent=2)


def diff_scans(old: dict, new: dict) -> dict:
    of = {f["fingerprint"]: f for f in old["findings"]}
    nf = {f["fingerprint"]: f for f in new["findings"]}
    op = {f"{p['host']}:{p['port']}" for p in old["open_ports"]}
    np_ = {f"{p['host']}:{p['port']}" for p in new["open_ports"]}
    # A finding that is now suppressed by the ignore file still exists; it was
    # not fixed, so it must not be reported as resolved.
    sup = {f["fingerprint"] for f in new.get("suppressed", [])}
    return {
        "new_findings": [nf[k] for k in nf.keys() - of.keys()],
        "resolved_findings": [of[k] for k in of.keys() - nf.keys() - sup],
        "new_ports": sorted(np_ - op),
        "closed_ports": sorted(op - np_),
        "new_subdomains": sorted(set(new["subdomains"]) - set(old["subdomains"])),
        "removed_subdomains": sorted(set(old["subdomains"]) - set(new["subdomains"])),
    }


def worst_severity(result: dict) -> int:
    return max((SEV_RANK[f["severity"]] for f in result["findings"]), default=-1)
