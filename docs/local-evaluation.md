# REK local evaluation guide

This guide runs REK entirely against an intentionally vulnerable synthetic application on `127.0.0.1`. All identities and secret-shaped values are fictional. Do not expose the lab or reuse this profile for an external target.

## 1. Prerequisites

From the repository:

```bash
cd /path/to/rek
python3 -m venv .venv
source .venv/bin/activate
python -m pip install requests termcolor flask cryptography playwright
```

The validated environment used Python 3.13, Flask, Requests, Cryptography, Playwright, and the locally installed Google Chrome browser. Chrome is needed only for the Browser studio. If Chrome is unavailable, install Playwright Chromium:

```bash
python -m playwright install chromium
```

No hosted model, API key, Docker image, or external target is required for the deterministic local run.

## 2. Start the vulnerable lab

In terminal 1:

```bash
cd /path/to/rek
source .venv/bin/activate
python labs/rek_lab.py --host 127.0.0.1 --port 5055
```

The lab prints its URL and remains running. It contains both vulnerable endpoints and `/secure/*` true-negative controls.

## 3. Start REK and the dashboard

In terminal 2:

```bash
cd /path/to/rek
source .venv/bin/activate
export REK_LAB_ALICE_HEADERS='{"X-User-Id":"1"}'
export REK_LAB_BOB_HEADERS='{"X-User-Id":"2"}'
python rek.py hunt --profile labs/local-profile.json
```

REK starts the run automatically and opens Mission Control. If the browser does not open, copy the private URL printed in the terminal. It contains a per-launch access token; keep it local.

To prevent automatic browser opening:

```bash
python rek.py hunt --profile labs/local-profile.json --no-browser
```

The current validated run produced **26 completed tasks, 46 captured exchanges, and 7 review findings**. Exact counts can change as crawl and deduplication logic evolves.

## 4. Expected findings

Open **Findings**. The validated lab run reports these items as `needs_review`, not as automatically confirmed vulnerabilities:

| Count | Severity | Finding |
| ---: | --- | --- |
| 2 | High | Cross-identity object access for the two synthetic users |
| 1 | High | Credential-shaped value exposed in client-side JavaScript |
| 1 | Medium | Arbitrary CORS origin reflected with credential support |
| 1 | Medium | Database error differential after a syntax probe |
| 1 | Medium | Unencoded reflection in HTML context |
| 1 | Low | Unvalidated external redirect |

Reflection alone does not prove executable XSS, and a database error alone does not prove SQL injection. Those assessments intentionally require further validation.

## 5. Inspect and replay evidence

1. Open **Traffic & replay**.
2. Select an exchange.
3. Inspect the request headers/body and response headers/body.
4. Select **Show evidence** on a finding to open its linked exchange.
5. Select **Replay request** to issue the same request again.

The replay creates a new evidence ID. In the validated dashboard smoke test, replaying exchange `1` created exchange `47` with HTTP 200.

Credentials are redacted in the normal index and UI. Full request data needed for replay is encrypted in the run's artifact store.

## 6. Verify findings manually

Only mark a finding verified after your own reproduction.

### IDOR and its secure control

```bash
curl -H 'X-User-Id: 1' http://127.0.0.1:5055/vuln/users/2
curl -H 'X-User-Id: 1' http://127.0.0.1:5055/secure/users/2
```

Expected: the vulnerable route returns Bob's synthetic record; the secure route returns HTTP 403.

### SQL error differential

```bash
curl 'http://127.0.0.1:5055/vuln/search?q=%27'
curl 'http://127.0.0.1:5055/secure/search?q=%27'
```

Expected: the vulnerable route returns a synthetic SQLite error; the secure route returns HTTP 200.

### Encoded reflection control

```bash
curl 'http://127.0.0.1:5055/vuln/search?q=rek%3Cxss%3E'
curl 'http://127.0.0.1:5055/secure/search?q=rek%3Cxss%3E'
```

Expected: the vulnerable route reflects raw markup; the secure route HTML-encodes it.

After manual verification, use **Mark verified** with a review note. Use **Reject** for false positives and **Needs review** when more work is required.

## 7. Browser studio and authentication takeover

Open **Browser**.

1. Leave **headless** checked for automated navigation and captures, or clear it for manual authentication.
2. Select **Launch browser**.
3. Navigate to `http://127.0.0.1:5055/login`.
4. For manual login, clear **headless**, select **Take over**, and use the opened Chrome window.
5. Log in with either synthetic account:
   - `alice` / `lab-password`
   - `bob` / `lab-password`
6. Select **Hand back** after authentication.
7. Capture the DOM, a screenshot, or encrypted cookies.

Headless sessions support navigation and artifacts but not interactive takeover. Closing the run or browser session stops it.

## 8. Coverage, deduplication, and reports

- **Coverage & dedup** shows tested/untested assets and shared root-cause clusters. Similarity does not silently merge distinct impacts.
- **Report** displays JSON or redacted Markdown and supports Markdown download.
- Each run directory contains `profile.json`, `graph.db`, `control.db`, `report.json`, `report.md`, encrypted artifacts, and execution records.

Run directories are created under:

```text
~/.rek/runs/<run-id>/
```

## 9. Terminal-only run and resume

Run without the dashboard:

```bash
python rek.py hunt --profile labs/local-profile.json --no-dashboard
```

The command prints the run directory and report paths.

Resume using the profile saved in the run directory:

```bash
python rek.py hunt --resume ~/.rek/runs/<run-id> --no-dashboard
```

Completed work and negative results are reused; completed intents are not duplicated. The dashboard supports **Pause**, **Resume**, and **Stop** during active work.

## 10. Optional adaptive planner

The deterministic local run needs no model. To enable model-generated follow-up experiments, configure a model and add `--adaptive`:

```bash
python -m rek_agent models list
python rek.py hunt --profile labs/local-profile.json --adaptive
```

Model planning is additive. If the model is unavailable or returns an invalid proposal, the deterministic research path continues and records the planner limitation.

## 11. Run the regression suites

```bash
cd /path/to/rek
source .venv/bin/activate
python -m unittest discover -p 'test_*.py' -v
python -m unittest discover -s tests -v
node --test review/test/agent.test.cjs
```

Validated result for this build: **149 Python tests and 13 Node tests passed**, including real Docker execution, real Chrome navigation, full research runs, replay, resume, and dashboard APIs.

## 12. Stop the lab

Press `Ctrl+C` in the lab terminal and in the REK dashboard terminal. The lab and dashboard bind to loopback only. Run artifacts remain under `~/.rek/runs/` for review and resume.

## Evaluation boundary

This is a working local evaluation release, not proof of performance against a real program. The master plan's advanced protocol, cloud, mobile, binary, supply-chain, and field-validation tracks remain future milestones. Use the local results to verify the engine and operator workflow before selecting an authorized external engagement.
