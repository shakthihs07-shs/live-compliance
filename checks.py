"""Turns facts into pass, fail or unknown. No network access, so every rule can be tested."""
import datetime as dt


class Unread(Exception):
    pass


def value(fact):
    if "value" not in fact:
        raise Unread(fact.get("error", "not collected"))
    return fact["value"]


def inventory(facts, scope, now):
    missing = sorted(set(value(facts["public_repositories"])) - set(scope["repositories"]) - set(scope["out_of_scope"]))
    return not missing, f"Not listed: {', '.join(missing)}" if missing else "All public repositories are listed"


def change(repo, now):
    rules = value(repo["rules"])
    ok = "pull_request" in rules["types"] and bool(rules["required_checks"])
    return ok, f"Pull request and check '{', '.join(rules['required_checks'])}' required" if ok else "main can be changed without a pull request or a passing check"


def tests(repo, now):
    run = value(repo["tests"])
    if not run:
        return False, "No completed test run on main"
    return run["conclusion"] == "success", f"Last run {run['created_at'][:10]}: {run['conclusion']}"


def updates(repo, now):
    ok = any("dependabot" in f for f in value(repo["files"]))
    return ok, "Dependabot is configured" if ok else "No Dependabot configuration"


def reporting(repo, now):
    ok = any(f.endswith("SECURITY.md") for f in value(repo["files"]))
    return ok, "SECURITY.md is present" if ok else "No SECURITY.md"


def ports(srv, now):
    if not value(srv["reachable"]):  # a server that is down also looks closed
        raise Unread("server not reachable")
    found = value(srv["open_ports"])
    return not found, f"Open: {', '.join(map(str, found))}" if found else "All tested internal ports are closed"


def login(srv, now):
    methods = value(srv["ssh_methods"])
    return methods == ["publickey"], f"Server accepts: {', '.join(methods)}"


def crypto(srv, now):
    days = (dt.datetime.fromisoformat(value(srv["certificate_end"])) - now).days
    old = value(srv["old_tls_accepted"])
    return days >= 14 and not old, f"Certificate has {days} days left; old TLS {'accepted' if old else 'refused'}"


def monitoring(srv, now):
    event, engine = value(srv["last_event_age"]), value(srv["engine_age"])
    return event <= 1800 and engine <= 600, f"Last event {event} s ago, detection ran {engine} s ago"


def privacy(srv, now):
    m = value(srv["masking"])
    if not m["events"]:
        raise Unread("no events to inspect")
    age = (now - dt.datetime.fromisoformat(m["oldest_event"].replace("Z", "+00:00"))).days
    return m["unmasked"] == 0 and m["retention_days"] == 30 and age <= 31, f"{m['unmasked']} of {m['events']} events unmasked; oldest event {age} days"


CHECKS = {"INV-01": inventory, "CHG-01": change, "TST-01": tests, "VUL-01": updates, "REP-01": reporting,
          "NET-01": ports, "ACC-01": login, "CRY-01": crypto, "MON-01": monitoring, "PRV-01": privacy}


def evaluate(facts, scope, controls):
    now, results = dt.datetime.fromisoformat(facts["collected_at"]), []
    for c in controls:
        targets = {"github": {"GitHub account": (facts, scope)}, "server": {scope["server"]["name"]: (facts["server"],)},
                   "repository": {n: (r,) for n, r in facts["repositories"].items()}}[c["source"]]
        for system, args in targets.items():
            try:
                ok, detail = CHECKS[c["id"]](*args, now)
                status = "pass" if ok else "fail"
            except Unread as e:
                status, detail = "unknown", f"Could not read: {e}"
            results.append({"control": c["id"], "system": system, "status": status, "detail": detail})
    return results
