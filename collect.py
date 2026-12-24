"""Collects facts, never judgements. Everything here is visible to any outsider, so publishing it reveals nothing new."""
import datetime as dt, json, os, re, socket, ssl, subprocess, urllib.request
from concurrent.futures import ThreadPoolExecutor

API = "https://api.github.com"


def get(url, token=None):
    headers = {"User-Agent": "live-compliance"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
        return json.load(r)


def fact(read):
    """A fact that could not be read is recorded as an error, so it can never look like a pass or a fail."""
    try:
        return {"value": read()}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"[:200]}


def repository(owner, name, token):
    base = f"{API}/repos/{owner}/{name}"

    def rules():
        found = get(f"{base}/rules/branches/main?per_page=100", token)
        checks = [c["context"] for r in found if r["type"] == "required_status_checks"
                  for c in r["parameters"]["required_status_checks"]]
        return {"types": sorted({r["type"] for r in found}), "required_checks": sorted(checks)}

    def tests():
        runs = get(f"{base}/actions/workflows/ci.yml/runs?branch=main&status=completed&per_page=1", token)["workflow_runs"]
        return {k: runs[0][k] for k in ("conclusion", "created_at", "head_sha")} if runs else None

    def files():
        tree = get(f"{base}/git/trees/main?recursive=1", token)
        if tree["truncated"]:
            raise ValueError("file list is incomplete")
        wanted = re.compile(r"(\.github/dependabot\.ya?ml|(\.github/|docs/)?SECURITY\.md)$")
        return [t["path"] for t in tree["tree"] if wanted.match(t["path"])]

    return {"rules": fact(rules), "tests": fact(tests), "files": fact(files)}


def port_open(address, port):
    try:
        socket.create_connection((address, port), timeout=4).close()
        return True
    except (ConnectionRefusedError, TimeoutError):
        return False


def ssh_methods(address, port):
    # Offers no key, so the server answers with the login methods it accepts. The user name does not exist.
    out = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                          "-o", "ConnectTimeout=8", "-o", "PubkeyAuthentication=no", "-p", str(port), f"auditor@{address}", "true"],
                         capture_output=True, text=True, timeout=25).stderr
    found = re.search(r"Permission denied \(([^)]*)\)", out)
    if not found:
        raise ValueError("server did not list its login methods")
    return found[1].split(",")


def certificate_end(host):
    with socket.create_connection((host, 443), timeout=10) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
        return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]), dt.timezone.utc).isoformat()


def old_tls_accepted(host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    try:
        with socket.create_connection((host, 443), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host):
            return True
    except ssl.SSLError as e:
        if "ALERT" in (e.reason or ""):  # the server refused; any other error may be this computer's own limit
            return False
        raise


def masking(host):
    events = get(f"https://{host}/api/events?limit=200")
    bad = [e for e in events if not re.fullmatch(r"(\d+\.){3}x|[0-9a-f:]+::/48", e["src"]) or {"src_hash", "password", "PASSWORD"} & e.keys()]
    stats = get(f"https://{host}/api/stats?hours=24")
    return {"events": len(events), "unmasked": len(bad), "retention_days": stats["retention_days"], "oldest_event": stats["first_event"]}


def server(s):
    host, address = s["hostname"], s["address"]

    def open_ports():
        with ThreadPoolExecutor() as pool:
            return [p for p, is_open in zip(s["must_be_closed"], pool.map(lambda p: port_open(address, p), s["must_be_closed"])) if is_open]

    return {
        "reachable": fact(lambda: port_open(address, 443)),
        "open_ports": fact(open_ports),
        "ssh_methods": fact(lambda: ssh_methods(address, s["admin_port"])),
        "certificate_end": fact(lambda: certificate_end(host)),
        "old_tls_accepted": fact(lambda: old_tls_accepted(host)),
        "last_event_age": fact(lambda: get(f"https://{host}/api/health")["age_seconds"]),
        "engine_age": fact(lambda: get(f"https://{host}/api/soc")["engine_age_seconds"]),
        "masking": fact(lambda: masking(host)),
    }


def collect(scope, now, token=os.environ.get("GITHUB_TOKEN")):
    owner = scope["owner"]
    return {
        "collected_at": now.isoformat(timespec="seconds"),
        "public_repositories": fact(lambda: sorted(r["name"] for r in get(f"{API}/users/{owner}/repos?per_page=100", token))),
        "repositories": {r: repository(owner, r, token) for r in scope["repositories"]},
        "server": server(scope["server"]),
    }
