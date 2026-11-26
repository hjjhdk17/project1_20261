# sigma2wazuh

Academic prototype that turns Sigma rules (`windows` / `process_creation`) into Wazuh XML (`<field type="pcre2">`) and a JSON report. pySigma parses the YAML. Field mapping and XML generation are in this repository.

**0.8.0.** Phases 0–9 are done. Phase 9 only cuts a deploy file, so the package version stays at 0.8.0. Lab run on 2026-11-19: seven selected rules, 7/7 `DETECT_OK`. `xml_valid` means the local XML check passed.

Pipeline: `parse` → `analyze` → `map` → `convert` → optional `--notify` → `scripts/phase9_select_rules.py`.

MVP fields: `Image`, `CommandLine`, `ParentImage`, `OriginalFileName`, `User`. Modifiers: exact, `endswith`, `startswith`, `contains`, `contains|all`. Conditions: one selection, `all of`, `1 of`, `A and not B`.

## Requirements

- Python `>=3.11,<4` (this machine: CPython 3.14.4)
- `pysigma==2.0.2`, `PyYAML==6.0.3`, `pytest==8.4.2`
- Transitive pins: `requirements.lock`

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e .
python -m pip install -r requirements.lock
```

The editable install provides `sigma2wazuh` and `python -m sigma2wazuh`.

## Usage

Global flags: `--version`, `--config` (default `config/default.yaml`), `--log-level`.

`--input` may be repeated. Paths are deduped by resolved path and records are sorted by `rule_path`. `--force` is required when a destination file already exists. `convert` checks the XML path and the JSON path before it writes either file. If both flags resolve to the same path, the command exits 1 and writes nothing.

```bash
sigma2wazuh validate-config

sigma2wazuh parse \
  --input input/sigma_rules/curated \
  --output output/phase2-parse.json \
  --force

sigma2wazuh analyze \
  --input input/sigma_rules/curated \
  --output output/phase3-support.json \
  --force

sigma2wazuh map \
  --input input/sigma_rules/curated \
  --output output/phase4-ir.json \
  --force

sigma2wazuh convert \
  --input input/sigma_rules/curated \
  --output-xml output/phase5-rules.xml \
  --output-report output/phase5-report.json \
  --force
```

Defaults when an output flag is omitted:

| Command | Default |
|---|---|
| `parse` | `output/phase2-parse.json` |
| `analyze` | `output/phase3-support.json` |
| `map` | `output/phase4-ir.json` |
| `convert` | `output/phase5-rules.xml` and `output/phase5-report.json` |

`map` and `convert` read `config/field_mapping.yaml`. Override with `--field-mapping`.

### Exit codes

| Code | When |
|---|---|
| 0 | Files written, no rule `FAILED`. `UNSUPPORTED` and `SKIPPED` still exit 0. |
| 3 | Files written, at least one rule `FAILED`. Stdout and the log omit `OK`. |
| 1 | Config or runtime error, or the write was refused. |
| 2 | CLI usage error (argparse). |

Exit 1 covers an existing file without `--force`, and two destination flags that resolve to one path.

`convert` also exits 3 when parse or support is `FAILED`, even if that record's `conversion_status` is `SKIPPED`. A map failure such as `WILDCARD_UNSUPPORTED` stays `SKIPPED` and leaves the `convert` exit code alone. `map` exits 3 when `map_failed` or `skipped_failed` is greater than 0.

### Telegram

`convert --notify` sends one plain-text summary after both output files are on disk. The flag is off unless you pass it. Export the variables in the shell. Writing them into `.env` is not enough. The program has no `.env` loader.

```bash
set -a
source .env
set +a
sigma2wazuh convert --input input/sigma_rules/curated --notify --force
```

`.env.example` names `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Copy it to `.env` and fill it in locally. `.env` is gitignored.

A send failure (missing variable, HTTP error, HTTP 200 with `"ok": false`, network error, timeout) prints one stderr line and leaves the exit code at 0 or 3. That line names the failure. It leaves out the token, the chat id, and the request URL. Exit 1 happens before notify, so no message is sent.

### Lab deploy file

```bash
python scripts/phase9_select_rules.py \
  --source-xml output/phase5-rules.xml \
  --source-report output/phase5-report.json \
  --output-xml output/sigma2wazuh_phase9.xml \
  --manifest output/phase9-manifest.json \
  --force
```

The script keeps ids `100000`, `100002`, `100004`, `100006`, `100007`, `100008`, and `100011`, and only when that record is `SUCCESS` and `xml_valid` is true. Any other status, a missing id, or `xml_valid` other than true writes nothing. The manifest stores the SHA-256 of the source XML and of the deploy XML. `--force` is required when either output already exists.

The 2026-11-19 lab left `sigma2wazuh_phase9.xml` on the manager for the demo. Rollback has not been run.

## Configuration

`config/default.yaml`: `rule_id_base` 100000, `if_sid` 61603 (lab Sysmon Event ID 1), levels informational / low / medium / high / critical map to 3 / 5 / 8 / 12 / 15.

`config/field_mapping.yaml` maps the five MVP fields to `win.eventdata.image`, `win.eventdata.commandLine`, `win.eventdata.parentImage`, `win.eventdata.originalFileName`, and `win.eventdata.user`. Each `\` in a matched literal is doubled before the regex, because the lab stores one backslash as `\\`.

## Tests

```bash
python -m pytest -q
python -m pytest -q -m slow
```

`pytest -q` runs Phases 0–9 and skips the corpus test. `-m slow` converts the 1,193-rule snapshot. The matcher in `evaluator.py` checks `<field type="pcre2">` and assumes the event already passed `if_sid` 61603.

## Layout

```
src/sigma2wazuh/    cli, config, parsing, support_analyzer, mapper,
                    wazuh_generator, evaluator, telegram_notifier
config/             default.yaml, field_mapping.yaml
input/sigma_rules/  pinned SigmaHQ snapshot and the curated sample
tests/              fixtures and phase tests
scripts/            dataset tools, phase9_select_rules.py
output/             generated files (gitignored except .gitkeep)
```

`docs/`, `reports/`, and `project1_sigma_wazuh_design/` are on this machine and are gitignored.

## Limits

- Lab detection covers those seven rules, chosen from 23 curated rules. The 265 successful `<rule>` blocks from the full snapshot were not loaded on the manager.
- Negative checks were `notepad` and `echo hello`.
- Stock Wazuh rules in the `92xxx` range can still shadow other events.
- A live Telegram screenshot was not saved.

## Dataset

SigmaHQ commit `ccbb0369507f796db0b0ae6854c8a2be471b9d84`, tree `rules/windows/process_creation/`.
