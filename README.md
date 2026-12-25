# REK

REK is a local console for authorized security research. You give it a target and scope, and its agents map the surface, run checks, and collect evidence for you to review. It runs on your machine at `127.0.0.1`.

![REK Mission Control showing a completed run against the bundled lab](docs/console.png)

## Run it

You need Python 3.10 or newer.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-console.txt
python3 rek.py
```

REK opens Mission Control in your browser. If it doesn't, copy the private URL printed in the terminal. It contains an access token, so don't share it.

1. Click **New research**.
2. Enter a target and its scope, or pick a saved program.
3. Change the run settings or model if you want to, then start.

Only test systems you have permission to test.

### Try it safely first

The repository includes a deliberately vulnerable practice app. Start it in one terminal:

```bash
.venv/bin/python labs/rek_lab.py --port 5055
```

Then start REK against it in another:

```bash
export REK_LAB_ALICE_HEADERS='{"X-User-Id":"1"}'
export REK_LAB_BOB_HEADERS='{"X-User-Id":"2"}'
python3 rek.py hunt --profile labs/local-profile.json
```

The [local evaluation guide](docs/local-evaluation.md) lists the findings to expect.

## What you see

| Tab | Shows |
|---|---|
| Overview | Sessions, progress and the research flow. Add or edit goals here |
| Programs | Saved targets with their scope |
| Resource graph | What was collected, what is planned and what isn't covered, by host |
| Findings | Possible issues and their evidence, waiting for your review |
| Agents, Timeline, Traffic, Coverage | What ran, when, and every captured request |
| Browser | A browser you can use to capture evidence |
| Report | The report for the current run |

![Resource graph for the bundled lab](docs/resource-graph.png)

## Common commands

```bash
python3 rek.py                                  # open the console
python3 rek.py hunt example.com                 # research one exact host
python3 rek.py hunt example.com --scope scope.txt
python3 rek.py hunt --resume ~/.rek/runs/RUN_ID  # continue a run
python3 rek.py defend --demo                    # review queue for existing issues (Node.js 22+)
python3 rek.py --interactive                    # older scanner menu
```

Runs are saved in `~/.rek`. Set `REK_HOME` to use another folder. Set `REK_PROGRAMS_DIR` to the folder that holds your saved programs.

### Older scanners

The scanner menu, `python3 rek.py -d example.com` and the playbooks need more packages. Their pinned versions don't install on Python 3.14, so create `.venv` with Python 3.12:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-console.txt -r requirements.txt
```

See the [recon toolkit guide](docs/legacy-guide.md) for every option.

## Folders

| Path | Contents |
|---|---|
| `rek.py` | The one command that starts everything |
| `rek_agent/` | Research console, agents and engine |
| `scanners/` | Recon scanners, their API and the older web UI |
| `playbook/` | Recon and install scripts |
| `notebook/` | Private evidence notebook and session map |
| `review/` | Issue review workspace and the `defend` command |
| `skills/` | Research methods the agents follow |
| `labs/` | The practice app |
| `wordlists/` | Wordlists for the scanners |
| `tests/` | Tests |
| `docs/` | Guides |

`config.conf` and `resolvers.txt` stay in the main folder because the playbooks read them there.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests
```

`test_local_api_guard` also needs the packages in `requirements.txt`.

## More guides

[Local evaluation](docs/local-evaluation.md) · [How the agents work](docs/autonomous.md) · [Evidence notebook](docs/research-workspace.md) · [Defend](docs/defend.md) · [Review workspace](docs/review.md) · [Recon toolkit](docs/legacy-guide.md)

## Authors and license

Jayresearcher, NarutoX, Ninja, jackb898. See [LICENSE.txt](LICENSE.txt).
