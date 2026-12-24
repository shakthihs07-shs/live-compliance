"""Builds one static page from the record. No scripts from elsewhere, no tracking."""
import datetime as dt
from html import escape as e

WORD = {"pass": "Pass", "fail": "Fail", "unknown": "Unknown"}
RANK = ["pass", "unknown", "fail"]
CSS = """
:root{color-scheme:light dark;--bg:#fff;--soft:#eef2fb;--ink:#0b1f4b;--mut:#45527a;--line:#cfd8ee;--acc:#c60d53;--pass:#2a5bd7;--fail:#c60d53}
@media (prefers-color-scheme:dark){:root{--bg:#070f26;--soft:#0e1a3c;--ink:#eef2ff;--mut:#aab7dc;--line:#26376b;--acc:#ff7aa8;--pass:#8fb1ff;--fail:#ff5c94}}
*{box-sizing:border-box;margin:0}
body{background:var(--bg);color:var(--ink);font:17px/1.6 "Segoe UI",system-ui,sans-serif}
main,header>div,footer{max-width:1120px;margin:0 auto;padding:0 20px}
header{background:#0b1f4b;color:#fff;padding:48px 0}
h1{font-size:clamp(30px,5vw,48px);line-height:1.1;letter-spacing:-.02em;text-wrap:balance}
h2{font-size:28px;line-height:1.2;margin:56px 0 8px}
header p{color:#c3cfef;max-width:62ch;margin-top:14px}
.big{font-size:22px;color:#fff;font-weight:600}
a{color:var(--acc);font-weight:600;text-underline-offset:3px}header a{color:#ffa3c2}
a:focus-visible,summary:focus-visible,.scroll:focus-visible{outline:3px solid #e0115f;outline-offset:3px}
.note{color:var(--mut);max-width:70ch}
#stale{background:#c60d53;color:#fff;padding:12px 20px;text-align:center;font-weight:600}
.scroll{overflow-x:auto;margin-top:20px}
table{border-collapse:collapse;width:100%;font-size:16px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:12px 16px 12px 0;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:14px;color:var(--mut);font-weight:600}
td small{display:block;color:var(--mut);font-size:14px}
.nw{white-space:nowrap}
.s{white-space:nowrap;font-weight:600}
.s:before,.k i{content:"";display:inline-block;width:14px;height:14px;border-radius:4px;margin-right:8px;vertical-align:-2px;border:2px solid var(--pass)}
.pass:before,.k .pass{background:var(--pass)}.fail:before,.k .fail{background:var(--fail);border-color:var(--fail)}
.k{display:flex;gap:2px;flex-wrap:wrap}.k i{margin:0}
details{margin-top:4px}summary{cursor:pointer;color:var(--mut);font-size:14px}details li{font-size:14px;color:var(--mut)}details ul{padding-left:18px;margin:6px 0 0}
footer{color:var(--mut);padding-top:40px;padding-bottom:56px;font-size:15px}
code{background:var(--soft);padding:2px 6px;border-radius:4px;font-size:.92em}
"""
STALE = """const box=document.getElementById('stale');const h=(Date.now()-Date.parse(box.dataset.time))/36e5;
if(h>48){box.hidden=false;box.textContent='The last check is '+Math.floor(h/24)+' days old. Do not rely on the results below.'}"""


def worst(statuses):
    return max(statuses, key=RANK.index)


def day(iso):
    return dt.datetime.fromisoformat(iso).strftime("%d %b %Y").lstrip("0")


def build(entries, findings, controls, scope, problems):
    last, title = entries[-1], {c["id"]: c["title"] for c in controls}
    status = {c["id"]: worst([r["status"] for r in last["results"] if r["control"] == c["id"]]) for c in controls}
    count = {s: list(status.values()).count(s) for s in RANK}
    live, closed = [f for f in findings if not f["closed"]], [f for f in findings if f["closed"]]
    late = [f for f in live if f["due"] < last["time"][:10]]
    summary = f"{count['pass']} of {len(controls)} controls pass everywhere they apply"
    counts = ", ".join([f"{count['fail']} fail on at least one system", f"{count['unknown']} could not be fully read",
                        f"{len(live)} findings open", f"{len(late)} overdue"])

    rows = ""
    for c in controls:
        now = [r for r in last["results"] if r["control"] == c["id"]]
        history = "".join(f'<i class="{(s := worst([r["status"] for r in run["results"] if r["control"] == c["id"]] or ["unknown"]))}" title="{day(run["time"])}: {WORD[s]}"></i>'
                          for run in entries[-30:])
        details = "".join(f'<li>{e(r["system"])}: {WORD[r["status"]]}. {e(r["detail"])}</li>' for r in now)
        passed = sum(r["status"] == "pass" for r in now)
        rows += (f'<tr><td>{e(c["title"])}<details><summary>{passed} of {len(now)} passing</summary><ul>{details}</ul></details></td>'
                 f'<td class="nw">{c["iso"]}</td><td><span class="s {status[c["id"]]}">{WORD[status[c["id"]]]}</span></td><td><div class="k">{history}</div></td></tr>')

    def finding(f):
        end = f"Fixed {day(f['closed'])}" if f["closed"] else ("Overdue since " if f in late else "Due ") + day(f["due"])
        return (f'<tr><td class="nw">{f["id"]}</td><td>{e(title[f["control"]])}<small>{e(f["system"])}: {e(f["detail"])}</small></td>'
                f'<td>{f["severity"].capitalize()}</td><td>{e(f["owner"])}</td><td class="nw">{day(f["opened"])}</td><td class="nw">{end}</td></tr>')

    order = sorted(live, key=lambda f: (f["due"], f["id"]))
    head = "<tr><th>No.</th><th>Finding</th><th>Severity</th><th>Owner</th><th>Opened</th><th>{}</th></tr>"
    table = lambda items, label, name: (f'<div class="scroll" tabindex="0" role="region" aria-label="{name}"><table><thead>{head.format(label)}</thead>'
                                        f'<tbody>{"".join(map(finding, items))}</tbody></table></div>')
    record = (f"<p class=note>All {len(entries)} runs and their evidence match the record.</p>" if not problems else
              "<p><b>The record has been changed or is incomplete:</b></p><ul>" + "".join(f"<li>{e(p)}</li>" for p in problems) + "</ul>")
    outside = "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in scope["out_of_scope"].items())
    code = f"https://github.com/{scope['owner']}/live-compliance"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Live compliance: {summary}</title>
<meta name="description" content="Ten ISO/IEC 27001 controls tested every day against a live server and real code repositories.">
<style>{CSS}</style></head><body>
<div id="stale" data-time="{last['time']}" hidden></div>
<header><div><h1>Ten security controls, tested daily on real systems</h1>
<p class="big">{summary}</p><p>{counts}. Last checked {day(last['time'])}, {last['time'][11:16]} UTC.</p>
<p>Checks an internet-facing honeypot server and {len(scope['repositories'])} code repositories. <a href="{code}">How it works</a></p></div></header>
<main>
<h2>Open findings</h2>
{table(order, "Deadline", "Open findings") if live else '<p class="note">None.</p>'}
<h2>Controls</h2><p class="note">References are to ISO/IEC 27001:2022 Annex A. A control passes only if every system passes. "Unknown" means the check could not see the answer, and never counts as a pass.</p>
<div class="scroll" tabindex="0" role="region" aria-label="Controls"><table><thead><tr><th>Control</th><th>Reference</th><th>Now</th><th>Last {min(30, len(entries))} runs</th></tr></thead><tbody>{rows}</tbody></table></div>
{'<h2>Fixed findings</h2>' + table(sorted(closed, key=lambda f: f["closed"], reverse=True), "Result", "Fixed findings") if closed else ''}
<h2>Can you trust this record?</h2>{record}
<p class="note">Each run stores its evidence and the hash of the run before it. To check it yourself, run <code>python run.py verify</code>. This shows accidental or partial changes. It cannot stop the owner from rebuilding the whole record.</p>
<h2>Not checked</h2><div class="scroll" tabindex="0" role="region" aria-label="Not checked"><table><thead><tr><th>Repository</th><th>Reason</th></tr></thead><tbody>{outside}</tbody></table></div>
</main>
<footer>A one-person project covering a small environment. It is not a certification, and passing a check does not mean the whole ISO control is met.</footer>
<script>{STALE}</script></body></html>
"""
