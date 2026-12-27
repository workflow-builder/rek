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

Only want to scan for subdomains or run a playbook? Go to [Original REK](#original-rek-terminal-scanners-and-playbooks).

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
python3 rek.py --interactive                    # original scanner menu
```

Runs are saved in `~/.rek`. Set `REK_HOME` to use another folder. Set `REK_PROGRAMS_DIR` to the folder that holds your saved programs.

## Extend with MCP

REK speaks the [Model Context Protocol](https://modelcontextprotocol.io) so a run can call external security sidecars it does not reimplement in-process — reverse-engineering engines (Ghidra, rea), SAST/SCA services, scanning platforms (ScopeSentry). It is **off by default**: nothing launches until you write `~/.rek/mcp.json` (or point `REK_MCP_CONFIG` at one). Then the `mcp_status`, `mcp_list_tools` and `mcp_call` tools are available to every worker, with scope checks on every argument that leaves REK. See the [MCP guide](docs/mcp.md).

## Original REK: terminal scanners and playbooks

You don't need the console to run a scan. The original REK tools work straight from the terminal.

| Use | When you want |
|---|---|
| Single commands | One job, such as finding subdomains |
| Scanner menu | To pick a scanner and be asked for each value |
| Playbooks | A full recon run, from subdomains to a report |

### Install

**Python packages.** Every scanner needs these:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-console.txt -r requirements.txt
```

On Python 3.14 some packages may build from source, so this can take a while.

**Playbook tools.** You only need these for the playbooks. With `.venv` still active, run the installer that matches your playbook from the main REK folder:

```bash
export RECON_TOOLKIT_DIR="$PWD"
./playbook/install-script-v1.sh
```

It installs Go and tools such as subfinder, httpx, naabu, katana and gau. It uses Homebrew on macOS, or `apt`, `yum` or `pacman` on Linux, and may ask for your password. The Go tools go in `~/go/bin`. On Windows, use the `.py` installers and playbooks.

### Find subdomains

```bash
python3 rek.py -d example.com -o subs.txt
```

This checks public certificate records and a built-in wordlist, and searches GitHub commits for email addresses. It writes:

| File | Contents |
|---|---|
| `subs_dns_validated.txt` | Subdomains that resolve. Use this one for the next step |
| `subs.txt` | Every name it tried, including ones that don't exist |
| `subs_emails.csv` | Email addresses found on GitHub |

Add `-w wordlists/subdomains-top5000.txt` to try more names, or `--token YOUR_GITHUB_TOKEN` for the GitHub search.

### Run other scanners

```bash
# Which subdomains have a live website?
python3 rek.py --input subs_dns_validated.txt -o live.csv

# Look for directories and files on one site
python3 rek.py --url https://example.com --depth 2

# Checks that read a list of hosts
python3 rek.py --takeover --input subs_dns_validated.txt -o takeover.csv
python3 rek.py --headers-audit --input subs_dns_validated.txt -o headers.csv

# The favicon check needs full URLs, so add https:// first
sed 's#^#https://#' subs_dns_validated.txt > urls.txt
python3 rek.py --favicon-scan --input urls.txt -o favicons.csv

# Checks that take a domain
python3 rek.py --cloud-recon -d example.com
python3 rek.py --asn-recon -d example.com
python3 rek.py --github-dork -d example.com --token YOUR_GITHUB_TOKEN
python3 rek.py --email-domain example.com --token YOUR_GITHUB_TOKEN
```

Run `python3 rek.py --help` for more options.

### Use the scanner menu

```bash
python3 rek.py --interactive
```

Type the number of the scanner you want. Option 1 installs the playbook tools and runs a playbook for you.

### Run a playbook

Run playbooks from the main REK folder with `.venv` active. `RECON_TOOLKIT_DIR` tells them where to find the scanners, `config.conf` and wordlists.

```bash
source .venv/bin/activate
export RECON_TOOLKIT_DIR="$PWD"
./playbook/rek-playbook-v1.sh -d example.com
```

| Playbook | What it does | Installer |
|---|---|---|
| `rek-playbook-v1.sh` | The fullest run. Adds cloud, takeover, header, parameter and Nuclei checks | `install-script-v1.sh` |
| `rek-playbook.sh` | Standard run: subdomains, live hosts, ports, URLs and JavaScript | `install-script.sh` |
| `rek-playbook-v2.sh` | Crawls one site and runs Nuclei. It asks for the URL when it starts | `install-script-v2.sh` |

Nuclei comes with `install-script-v2.sh`, so run that too if you want the Nuclei checks in v1.

Skip the steps you don't need:

```bash
./playbook/rek-playbook-v1.sh -d example.com --skip-portscan --skip-jsanalysis
```

`-h` lists every option for `rek-playbook-v1.sh` and `rek-playbook.sh`. Results and the report go in `results/`, in a folder named after the domain and time.

**API keys** are optional. Pass them with `--chaos-key`, `--github-token` or `--gitlab-token`, or set them in `config.conf`. Git tracks that file, so don't commit it with your keys in it.

The [recon toolkit guide](docs/legacy-guide.md) covers every option in detail.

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

[Local evaluation](docs/local-evaluation.md) · [How the agents work](docs/autonomous.md) · [Evidence notebook](docs/research-workspace.md) · [MCP sidecars](docs/mcp.md) · [Defend](docs/defend.md) · [Review workspace](docs/review.md) · [Recon toolkit](docs/legacy-guide.md)

## Authors and license

Jayresearcher, NarutoX, Ninja, jackb898. See [LICENSE.txt](LICENSE.txt).
