"""Turn findings into a text, Markdown, JSON, HTML or shared-alert report."""
import html
import json
from collections import Counter

from . import alerts

ORDER = {"high": 0, "medium": 1, "low": 2}


def summary(fs, scope):
    c = Counter(f.severity for f in fs)
    return {"scope": scope, "high": c["high"], "medium": c["medium"], "low": c["low"]}


def _t(f):
    return f.time.strftime("%Y-%m-%d %H:%M") if f.time else ""


def text(fs, scope):
    s = summary(fs, scope)
    out = [f"Access-Audit: {s['high']} high, {s['medium']} medium, {s['low']} low ({scope})", ""]
    for f in fs:
        out.append(f"[{f.severity.upper():6}] {f.title}  ({f.technique}, {_t(f)})")
        out.append(f"         {f.evidence}")
        out.append(f"         -> {f.next_step}")
    if not fs:
        out.append("Nothing found.")
    return "\n".join(out) + "\n"


def markdown(fs, scope):
    s = summary(fs, scope)
    out = ["# Access-Audit report", "", f"{scope}: **{s['high']} high**, {s['medium']} medium, {s['low']} low.", "",
           "| Severity | What | When (UTC) | Evidence | ATT&CK |", "|---|---|---|---|---|"]
    for f in fs:
        out.append(f"| {f.severity} | {f.title} | {_t(f)} | {f.evidence.replace('|', '/')} | {f.technique} |")
    return "\n".join(out) + "\n"


def as_json(fs, scope):
    return json.dumps({"tool": "access-audit", "summary": summary(fs, scope),
                       "findings": [{"rule": f.rule, "severity": f.severity, "title": f.title, "technique": f.technique, "user": f.user,
                                     "source": f.ip, "time": f.time.isoformat() if f.time else "", "evidence": f.evidence,
                                     "next_step": f.next_step} for f in fs]}, indent=1)


def as_alerts(fs, host=""):
    return alerts.dumps([alerts.make("access-audit", "identity", f.severity, f.title, technique=f.technique, host=host, user=f.user,
                                     ip=f.ip, entity=f.user or f.ip or f.rule, evidence=f.evidence, next_step=f.next_step,
                                     time=f.time.isoformat() if f.time else None) for f in fs])


def as_html(fs, scope):
    s = summary(fs, scope)
    rows = "".join(f"<tr class='{f.severity}'><td>{f.severity}</td><td>{html.escape(f.title)}<br><small>{html.escape(f.evidence)}</small></td>"
                   f"<td>{_t(f)}</td><td>{html.escape(f.next_step)}</td><td>{f.technique}</td></tr>" for f in fs)
    return f"""<!doctype html><html lang='en'><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Access-Audit report: findings and next steps."><link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EAA%3C%2Ftext%3E%3C%2Fsvg%3E"><title>Access-Audit report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}small{{color:#8899bb}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#8899bb}}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style>
<h1>$ access-audit</h1><p>{html.escape(scope)}: {s['high']} high, {s['medium']} medium, {s['low']} low.</p>
<table><tr><th>Severity</th><th>What</th><th>When (UTC)</th><th>What to do</th><th>ATT&amp;CK</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
