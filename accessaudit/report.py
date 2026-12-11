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
    return f"""<!doctype html><meta charset="utf-8"><title>Access-Audit report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}small{{color:#8899bb}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#8899bb}}</style>
<h1>$ access-audit</h1><p>{html.escape(scope)}: {s['high']} high, {s['medium']} medium, {s['low']} low.</p>
<table><tr><th>Severity</th><th>What</th><th>When (UTC)</th><th>What to do</th><th>ATT&amp;CK</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
