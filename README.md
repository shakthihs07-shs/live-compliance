# Live compliance

[![CI](https://github.com/shakthihs07-shs/live-compliance/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shakthihs07-shs/live-compliance/actions/workflows/ci.yml)

Ten ISO/IEC 27001:2022 controls, tested every day against systems that really run: an internet-facing honeypot server and seven code repositories, including this one. A failed control opens a finding with an owner and a deadline. The finding closes only when a later check passes.

**[Open the dashboard](https://shakthihs07-shs.github.io/live-compliance/)**

## How it works

```
collect.py  ->  checks.py  ->  ledger.py  ->  dashboard.py
  facts         pass/fail/     record and      static page
                unknown        findings
```

| Control | ISO 27001 | What is tested |
|---|---|---|
| INV-01 | A.5.9 | Every public repository is listed in `scope.json`, in scope or out with a reason |
| CHG-01 | A.8.32 | `main` needs a pull request and a passing check |
| TST-01 | A.8.29 | The latest test run on `main` passed |
| VUL-01 | A.8.8 | Dependency updates are automated |
| REP-01 | A.6.8 | There is a way to report a vulnerability |
| NET-01 | A.8.20 | Internal ports are closed to the internet |
| ACC-01 | A.8.5 | Admin login accepts keys only |
| CRY-01 | A.8.24 | The certificate is valid for 14 more days and TLS 1.0/1.1 is refused |
| MON-01 | A.8.16 | The honeypot logged an event in the last 30 minutes and detection ran in the last 10 |
| PRV-01 | A.8.11 | Published attack data is masked and older data is deleted after 30 days |

## Design choices

- **Unknown is not a pass.** If a check cannot see the answer, it says so. A server that is down also looks as if its ports were closed, so that result is Unknown. Unknown never closes a finding.
- **Only what an outsider can see.** The checks hold no password, key or account access to the systems. Publishing the evidence tells an attacker nothing new.
- **Findings cannot be edited.** They are worked out from the record each time. The only way to close one is to fix the problem.
- **Changes to the record show.** Every run stores its evidence and the hash of the run before it.
- **Code and evidence are separate.** Code is on `main`. The daily job may only add to the `evidence` branch.

## Limits

- It covers one person's small environment. It is not a certification.
- Each check tests one part of a control. A pass does not mean the whole ISO control is met.
- From outside, a rule can be seen but not whether an administrator may bypass it.
- The hash chain shows partial or accidental changes. The owner could still rebuild the whole record.
- Ports are sampled, not fully scanned.
- GitHub may start scheduled jobs late or skip them. The page shows a warning when the last check is over two days old.

## Run it

Python 3.10 or newer, no packages. It also needs the `ssh` program.

```
python run.py
python run.py verify
python -m unittest discover -s tests
```

Results go to `data/`, which `main` ignores. Without a `GITHUB_TOKEN`, GitHub allows 60 requests an hour, and one run uses about 20. Test only systems you own.
