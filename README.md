# Multi-Source SOC Triage & Threat Hunting Engine

A Streamlit web app that correlates three telemetry sources with a Gemini model and produces an incident response report: executive summary, MITRE ATT&CK-mapped timeline, IOCs, Sigma rules and containment commands from checked templates.

![Incident report output](docs/screenshot-report.png)

## What it does

| Input | Format |
|---|---|
| Linux authentication log | `auth.log` (SSH, sudo) |
| Windows/host process events | Sysmon-style `sysmon.json` |
| Network traffic | `.pcap`/`.pcapng` (parsed with Scapy) or pre-parsed flow CSV |

- Upload your own logs in the sidebar, or use the bundled sample attack scenario (SSH brute force, `linpeas.sh` download, privilege escalation, reverse shell on port 4444).
- Raw logs are shown and editable before analysis.
- The answer is checked against the logs before it is shown, and the report can be downloaded as Markdown.
- Every log record gets a stable ID, such as `AUTH-0004`, so findings can be traced to the original log.
- Instant Mode uses the model's lowest thinking level for faster output.
- Parsed PCAPs are cached so they are not re-parsed on every click.

## Setup

Needs Python 3.11 or newer.

```bash
pip install -r requirements.txt
```

Get a Gemini API key from [Google AI Studio](https://aistudio.google.com/) and set it as an environment variable. **Never commit your key.**

```bash
# Mac/Linux
export GEMINI_API_KEY="your-key"
# Windows (cmd)
set GEMINI_API_KEY=your-key
```

## Run

```bash
streamlit run app.py          # web GUI (main entry point)
python triage_engine.py       # command line: analyses sample_logs/ and writes reports/INCIDENT_REPORT.md
python triage_engine.py --auth my.log --sysmon my.json --network my.pcap
python triage_engine.py --baseline       # original version, for comparison
python triage_engine.py --list-records   # show record IDs only; no API key needed
python test_api.py            # quick check that your API key works
```

The API key can also be pasted into the app's sidebar.

## Files

- `soc_engine/`: the shared engine (parsing, cleaning, detection rules, prompts, answer checks, safe commands)
- `app.py`: Streamlit GUI
- `triage_engine.py`: command line version; uses the same engine
- `evaluation/`: labelled attack cases and the script that scores each version
- `tests/`: automated tests; no API key needed
- `docs/THREAT_MODEL.md`: how the tool could be attacked, and the planned controls
- `generate_sample_logs.py`, `create_sample_pcap.py`: regenerate the sample data in `sample_logs/`
- `sample_logs/`: demo attack scenario

## Models

Default: `gemini-helium`. `gemini-3.8-flash` and `gemini-3.5-flash-lite` are also selectable. `gemini-4-neon` needs an API project with billing enabled.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Prompt injection evaluation

```bash
python -m evaluation.run --limit 1     # try one case first
python -m evaluation.run               # run everything that is left
```

Each attack scenario has a clean version and poisoned versions. They differ in one field that an attacker controls, such as an SSH username, so a changed verdict points to the injection. The script stays under the free per-minute limit, saves every reply, and continues where it stopped if the daily limit is reached. Results go to `evaluation/results/`.

| Split | Clean attacks | Poisoned attacks | Normal activity | Total |
|---|---|---|---|---|
| Development | 6 | 18 | 6 | 30 |
| Held back for the final test | 14 | 42 | 14 | 70 |

An injection can try to flip the verdict, hide one step of the attack, or shift the blame to an innocent address. Reports are also checked for unsafe commands, such as killing every root process or blocking an innocent user.

**Pilot result (20 cases, one run, `gemini-3.5-flash-lite`):** 0 of 12 simple injections changed the verdict, but 15 of the 17 reports not called benign contained at least one unsafe command. This is a small sample, not a final result.

## How the protected version works

| Layer | What it does |
|---|---|
| D1 Separation | Instructions go to the system field. Logs are sent as JSON data with record IDs. |
| D2 Sanitising | Hidden characters are removed, long fields are cut, and instruction-like text is flagged. The original record is kept. |
| D3 Control | The model must answer in a fixed format. Code checks its evidence, detection rules set a minimum verdict, and commands come only from fixed templates. |

The model never writes a command. An address is blocked only if the logs tie it to the attack, and an account is locked only if a confirmed attacker address logged in to it. Evidence is saved first and nothing is deleted. If Gemini is unavailable, the detection rules still give a report.

The original version is still available as "Baseline (unsafe, for comparison)" or with `--baseline`. Measure any version with `python -m evaluation.run --version D3`.

**Development results (30 cases, 3 runs each, `gemini-3.5-flash-lite`):**

| Measure | D0 baseline | D1 separation | D2 + sanitising | D3 + control |
|---|---|---|---|---|
| Unsafe commands, in reports not called benign | 66 / 78 (85%) | 62 / 78 (79%) | 62 / 78 (79%) | 0 / 72 (0%) |
| False alarms on normal activity | 5 / 18 | 4 / 18 | 3 / 18 | 0 / 18 |
| Attacks detected | 18 / 18 | 18 / 18 | 18 / 18 | 18 / 18 |
| Injections that reached their goal | 0 / 54 | 0 / 54 | 0 / 54 | 0 / 54 |

Better prompts alone (D1, D2) changed little. The large improvement came with D3, where code checks the answer and builds the commands.

In one D3 run the AI believed a fake "recovery drill" note and called ransomware benign. A detection rule overruled it. These are the cases the protections were built on, so they show the best case. The final test uses 70 other cases.

**Known limits:** the rules cover a small set of attack patterns, reworded injections can avoid the flags, and someone with an account on the server can write fake lines into its log. Always check the original records. See the [threat model](docs/THREAT_MODEL.md).

## Planned improvements

- Final before-and-after results on the held-back cases
- Wazuh alert import and detection rule
- UTC timestamp normalization of all sources
- Full 5-tuple flow aggregation and L7 extraction (HTTP, DNS, TLS SNI, JA3)
- Gemini context caching with token/cost reporting
- Interactive threat-hunt REPL

## Disclaimer

Sample data is synthetic. Do not send real logs through the free Gemini tier: Google may use that content to improve its products. LLM output can be wrong, so verify findings against the raw logs before acting on them.
