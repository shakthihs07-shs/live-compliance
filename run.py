"""python run.py          check everything, add it to the record and rebuild the page
python run.py verify   check that the record and its evidence are unchanged"""
import datetime as dt, json, sys
from pathlib import Path

import checks, collect, dashboard, ledger

HERE = Path(__file__).parent


def main(args, data=HERE / "data"):
    problems = ledger.verify(data)
    if args == ["verify"]:
        print("\n".join(problems) or f"Record intact: {len(ledger.read(data))} runs")
        return bool(problems)
    if args:
        sys.exit(__doc__)
    scope, controls = (json.loads((HERE / f).read_text("utf-8")) for f in ("scope.json", "controls.json"))
    facts = collect.collect(scope, dt.datetime.now(dt.timezone.utc))
    results = checks.evaluate(facts, scope, controls)
    entries = ledger.append(data, facts, results)
    found = ledger.findings(entries, controls, scope["responsible"])
    (data / "index.html").write_text(dashboard.build(entries, found, controls, scope, problems), encoding="utf-8", newline="\n")
    for r in results:
        if r["status"] != "pass":
            print(f"{r['status'].upper():8}{r['control']}  {r['system']}: {r['detail']}")
    print(f"Run {len(entries)}: {sum(r['status'] == 'pass' for r in results)} of {len(results)} checks pass, {sum(not f['closed'] for f in found)} findings open")
    print("\n".join(problems))
    return bool(problems)  # failed controls are findings, not errors; a broken record is an error


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
