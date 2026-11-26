# sigma2wazuh

Academic prototype that converts Sigma rules (`windows` / `process_creation`) into Wazuh XML rules (`<field type="pcre2">`) plus a JSON report. Sigma YAML is parsed with pySigma; field mapping and XML generation are implemented here.

Pipeline: `parse` → `analyze` → `map` → `convert` (optional `--notify`).

Supported scope:

- Fields: `Image`, `CommandLine`, `ParentImage`, `OriginalFileName`, `User`
- Modifiers: exact, `startswith`, `endswith`, `contains`, `contains|all`
- Conditions: single selection, `all of`, `1 of`, `A and not B`

## Requirements

- Python `>=3.11,<4`
- `pysigma==2.0.2`, `PyYAML==6.0.3`, `pytest==8.4.2` (full pins in `requirements.lock`)

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -e .
pip install -r requirements.lock
```

This installs the `sigma2wazuh` command (also runnable as `python -m sigma2wazuh`).

## Usage

```bash
sigma2wazuh validate-config
sigma2wazuh parse   --input input/sigma_rules/curated --force
sigma2wazuh analyze --input input/sigma_rules/curated --force
sigma2wazuh map     --input input/sigma_rules/curated --force
sigma2wazuh convert --input input/sigma_rules/curated --force
```

| Command | Default output |
|---|---|
| `parse` | `output/phase2-parse.json` |
| `analyze` | `output/phase3-support.json` |
| `map` | `output/phase4-ir.json` |
| `convert` | `output/phase5-rules.xml`, `output/phase5-report.json` |

Notes:

- Global flags: `--version`, `--config` (default `config/default.yaml`), `--log-level`.
- Output paths: `--output` (`--output-xml` / `--output-report` for `convert`).
- `--input` can be repeated; inputs are deduplicated and sorted by `rule_path`.
- Existing files are only overwritten with `--force`. `convert` checks both output paths before writing and refuses if they resolve to the same file.
- `map` and `convert` use `config/field_mapping.yaml` unless `--field-mapping` is given.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Output written, no rule `FAILED` (`UNSUPPORTED` / `SKIPPED` are fine) |
| 1 | Config or runtime error, or write refused |
| 2 | CLI usage error |
| 3 | Output written, at least one rule `FAILED` |

For `convert`, a parse or support failure counts as `FAILED` even if the rule's `conversion_status` is `SKIPPED`. Mapping failures such as `WILDCARD_UNSUPPORTED` stay `SKIPPED`. `map` returns 3 if `map_failed` or `skipped_failed` is non-zero.

### Telegram notification

`convert --notify` sends a short summary after both output files are written. Credentials are read from environment variables only (no `.env` loader):

```bash
cp .env.example .env   # fill in TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
set -a; source .env; set +a
sigma2wazuh convert --input input/sigma_rules/curated --notify --force
```

If sending fails, one error line is printed to stderr (without the token, chat ID or URL) and the exit code is unchanged. Nothing is sent when the command exits with 1.

## Configuration

- `config/default.yaml`: `rule_id_base` 100000, `if_sid` 61603 (Sysmon Event ID 1), level mapping informational/low/medium/high/critical → 3/5/8/12/15.
- `config/field_mapping.yaml`: maps the five fields to `win.eventdata.{image, commandLine, parentImage, originalFileName, user}`. Backslashes in literals are doubled because Wazuh stores `\` as `\\`.

## Tests

```bash
pytest -q           # unit and phase tests
pytest -q -m slow   # full conversion of the 1,193-rule snapshot
```

`evaluator.py` is a local matcher for the generated `<field type="pcre2">` checks; it assumes the event has already matched `if_sid` 61603.

## Layout

```
src/sigma2wazuh/    cli, config, parsing, support_analyzer, mapper,
                    wazuh_generator, evaluator, telegram_notifier
config/             default.yaml, field_mapping.yaml
input/sigma_rules/  pinned SigmaHQ snapshot and curated sample
tests/              fixtures and tests
scripts/            dataset tools, phase9_select_rules.py
output/             generated files (gitignored)
```

## Dataset

SigmaHQ commit `ccbb0369507f796db0b0ae6854c8a2be471b9d84`, path `rules/windows/process_creation/`.