"""Append-only record of every run. Each entry contains the hash of the one before it, and findings are worked out from
the entries, so an edited result, a deleted day or changed evidence breaks the chain."""
import datetime as dt, hashlib, json

DUE_DAYS = {"high": 14, "medium": 30, "low": 60}
START = "0" * 64


def digest(entry):
    return hashlib.sha256(json.dumps({k: v for k, v in entry.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()


def read(data):
    path = data / "ledger.jsonl"
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()] if path.exists() else []


def append(data, facts, results):
    entries = read(data)
    raw = json.dumps(facts, indent=1, sort_keys=True).encode()
    name = f"evidence/{facts['collected_at'][:19].replace(':', '')}Z.json"
    (data / "evidence").mkdir(parents=True, exist_ok=True)
    with open(data / name, "xb") as f:  # never overwrite evidence
        f.write(raw)
    entry = {"run": len(entries) + 1, "time": facts["collected_at"], "evidence": name, "evidence_sha256": hashlib.sha256(raw).hexdigest(),
             "results": results, "previous": entries[-1]["hash"] if entries else START}
    entry["hash"] = digest(entry)
    with open(data / "ledger.jsonl", "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entries + [entry]


def verify(data):
    """Returns the problems found; an empty list means the record is intact."""
    problems, previous = [], START
    entries = read(data)
    for n, e in enumerate(entries, 1):
        if e["run"] != n or e["previous"] != previous:
            problems.append(f"run {n}: an earlier entry was removed or changed")
        if e["hash"] != digest(e):
            problems.append(f"run {n}: the entry was changed")
        path = data / e["evidence"]
        if not path.exists():
            problems.append(f"run {n}: evidence is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != e["evidence_sha256"]:
            problems.append(f"run {n}: evidence was changed")
        previous = e["hash"]
    extra = {p.name for p in (data / "evidence").glob("*")} - {e["evidence"].split("/")[1] for e in entries}
    return problems + [f"evidence without an entry: {x}" for x in sorted(extra)]


def findings(entries, controls, owner):
    """A fail opens a finding, a later pass closes it. Unknown does neither: not being able to look is not a fix."""
    severity, live, done = {c["id"]: c["severity"] for c in controls}, {}, []
    number = 0
    for e in entries:
        for r in e["results"]:
            key = (r["control"], r["system"])
            if r["status"] == "fail" and key not in live:
                number += 1
                sev = severity[r["control"]]
                due = dt.date.fromisoformat(e["time"][:10]) + dt.timedelta(DUE_DAYS[sev])
                live[key] = {"id": f"F-{number:03}", "control": key[0], "system": key[1], "severity": sev, "owner": owner,
                             "opened": e["time"], "due": due.isoformat(), "closed": None, "detail": r["detail"]}
            elif r["status"] == "fail":
                live[key]["detail"] = r["detail"]
            elif r["status"] == "pass" and key in live:
                done.append({**live.pop(key), "closed": e["time"]})
    return sorted([*live.values(), *done], key=lambda f: f["id"])
