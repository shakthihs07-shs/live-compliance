import copy, datetime as dt, json, ssl, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import checks, collect, dashboard, ledger, run

SCOPE, CONTROLS = (json.loads((ROOT / f).read_text("utf-8")) for f in ("scope.json", "controls.json"))
SERVER = SCOPE["server"]["name"]
v = lambda x: {"value": x}


def good(day=1):
    repo = {"rules": v({"types": ["pull_request", "required_status_checks"], "required_checks": ["test"]}),
            "tests": v({"conclusion": "success", "created_at": "2026-12-01T00:00:00Z", "head_sha": "a"}),
            "files": v([".github/dependabot.yml", "SECURITY.md"])}
    return {"collected_at": f"2026-12-{day:02}T06:00:00+00:00", "public_repositories": v(SCOPE["repositories"] + list(SCOPE["out_of_scope"])),
            "repositories": {r: copy.deepcopy(repo) for r in SCOPE["repositories"]},
            "server": {"reachable": v(True), "open_ports": v([]), "ssh_methods": v(["publickey"]), "certificate_end": v("2027-02-18T00:00:00+00:00"),
                       "old_tls_accepted": v(False), "last_event_age": v(5), "engine_age": v(30),
                       "masking": v({"events": 200, "unmasked": 0, "retention_days": 30, "oldest_event": f"2026-11-{day + 5:02}T00:00:00Z"})}}


def status(facts, control, system=SERVER):
    return next(r["status"] for r in checks.evaluate(facts, SCOPE, CONTROLS) if (r["control"], r["system"]) == (control, system))


class Checks(unittest.TestCase):
    def test_healthy_systems_pass_everything(self):
        self.assertEqual({r["status"] for r in checks.evaluate(good(), SCOPE, CONTROLS)}, {"pass"})

    def test_each_control_can_fail(self):
        r = SCOPE["repositories"][0]
        cases = [("INV-01", "GitHub account", lambda f: f["public_repositories"]["value"].append("forgotten")),
                 ("CHG-01", r, lambda f: f["repositories"][r]["rules"]["value"].update(required_checks=[])),
                 ("CHG-01", r, lambda f: f["repositories"][r]["rules"]["value"].update(types=["required_status_checks"])),
                 ("TST-01", r, lambda f: f["repositories"][r].update(tests=v(None))),
                 ("TST-01", r, lambda f: f["repositories"][r]["tests"]["value"].update(conclusion="failure")),
                 ("VUL-01", r, lambda f: f["repositories"][r].update(files=v(["SECURITY.md"]))),
                 ("REP-01", r, lambda f: f["repositories"][r].update(files=v([".github/dependabot.yml"])))]
        cases += [(c, SERVER, lambda f, k=k, x=x: f["server"].update({k: v(x)})) for c, k, x in [
            ("NET-01", "open_ports", [8000]), ("ACC-01", "ssh_methods", ["publickey", "password"]), ("CRY-01", "old_tls_accepted", True),
            ("CRY-01", "certificate_end", "2026-12-10T00:00:00+00:00"), ("MON-01", "last_event_age", 1801), ("MON-01", "engine_age", 601)]]
        cases += [("PRV-01", SERVER, lambda f, k=k, x=x: f["server"]["masking"]["value"].update({k: x})) for k, x in [
            ("unmasked", 1), ("retention_days", 90), ("oldest_event", "2026-10-01T00:00:00Z")]]
        for control, system, change in cases:
            with self.subTest(control):
                f = good()
                change(f)
                self.assertEqual(status(f, control, system), "fail")
        self.assertEqual({c for c, *_ in cases}, {c["id"] for c in CONTROLS})

    def test_what_cannot_be_read_is_unknown(self):
        f = good()
        broken = {"error": "timeout"}
        f["public_repositories"] = broken
        f["repositories"] = {r: dict.fromkeys(("rules", "tests", "files"), broken) for r in f["repositories"]}
        f["server"] = dict.fromkeys(f["server"], broken)
        self.assertEqual({r["status"] for r in checks.evaluate(f, SCOPE, CONTROLS)}, {"unknown"})

    def test_a_server_that_is_down_does_not_count_as_closed_ports(self):
        f = good()
        f["server"]["reachable"] = v(False)
        self.assertEqual(status(f, "NET-01"), "unknown")


class OldTls(unittest.TestCase):
    def ask(self, reason):
        error = ssl.SSLError(1, reason)
        error.reason = reason
        with mock.patch("socket.create_connection"), mock.patch("ssl.SSLContext.wrap_socket", side_effect=error):
            return collect.fact(lambda: collect.old_tls_accepted("example.org"))

    def test_only_a_refusal_by_the_server_counts(self):
        self.assertEqual(self.ask("TLSV1_ALERT_PROTOCOL_VERSION"), v(False))
        self.assertIn("error", self.ask("NO_PROTOCOLS_AVAILABLE"))


class Record(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)

    def add(self, day, port_status="pass"):
        f = good(day)
        f["server"]["open_ports"] = {"pass": v([]), "fail": v([8000]), "unknown": {"error": "timeout"}}[port_status]
        return ledger.append(self.data, f, checks.evaluate(f, SCOPE, CONTROLS))

    def test_a_finding_opens_stays_through_unknown_closes_and_reopens_as_new(self):
        for d, s in enumerate(["pass", "fail", "unknown", "fail", "pass", "fail"], 1):
            entries = self.add(d, s)
        a, b = ledger.findings(entries, CONTROLS, "Owner")
        self.assertEqual((a["id"], a["opened"][:10], a["due"], a["closed"][:10]), ("F-001", "2026-12-02", "2026-12-16", "2026-12-05"))
        self.assertEqual((b["id"], b["opened"][:10], b["closed"]), ("F-002", "2026-12-06", None))

    def test_intact_record_verifies(self):
        for d in (1, 2, 3):
            self.add(d)
        self.assertEqual(ledger.verify(self.data), [])

    def test_tampering_is_noticed(self):
        for d in (1, 2, 3):
            self.add(d, "fail")
        path = self.data / "ledger.jsonl"
        original = path.read_text("utf-8")
        lines = original.splitlines(keepends=True)
        for name, text in {"edited result": original.replace('"fail"', '"pass"', 1), "deleted run": lines[0] + lines[2],
                           "swapped runs": lines[1] + lines[0] + lines[2], "deleted last run": lines[0] + lines[1]}.items():
            with self.subTest(name):
                path.write_text(text, "utf-8")
                self.assertTrue(ledger.verify(self.data))
        path.write_text(original, "utf-8")
        evidence = next((self.data / "evidence").iterdir())
        evidence.write_bytes(evidence.read_bytes().replace(b"8000", b"80"))
        self.assertTrue(ledger.verify(self.data))

    def test_page_escapes_text_and_shows_overdue(self):
        f = good()
        f["public_repositories"]["value"].append("<script>x")
        ledger.append(self.data, f, checks.evaluate(f, SCOPE, CONTROLS))
        late = good(1)
        late["collected_at"] = "2027-02-10T06:00:00+00:00"
        late["public_repositories"]["value"].append("<script>x")
        entries = ledger.append(self.data, late, checks.evaluate(late, SCOPE, CONTROLS))
        page = dashboard.build(entries, ledger.findings(entries, CONTROLS, "Owner"), CONTROLS, SCOPE, [])
        self.assertNotIn("<script>x", page)
        self.assertIn("Overdue since", page)

    def test_a_run_writes_the_page_and_a_broken_record_fails_it(self):
        with mock.patch("collect.collect", side_effect=[good(1), good(2)]), mock.patch("builtins.print"):
            self.assertFalse(run.main([], self.data))
            self.assertIn("10 of 10 controls pass", (self.data / "index.html").read_text("utf-8"))
            path = self.data / "ledger.jsonl"
            path.write_text(path.read_text("utf-8").replace("Certificate has", "Certificate had"), "utf-8")
            self.assertTrue(run.main([], self.data))


if __name__ == "__main__":
    unittest.main()
