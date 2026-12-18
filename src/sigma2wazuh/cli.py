"""CLI: validate-config, parse, analyze, map, convert, optional Telegram notify."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from functools import wraps
from logging import Logger
from pathlib import Path
from typing import Any

from sigma2wazuh import __version__
from sigma2wazuh.config import ConfigError, ProjectConfig, find_project_root, load_config
from sigma2wazuh.logging_setup import resolve_level, setup_logging
from sigma2wazuh.mapper import map_batch
from sigma2wazuh.parsing import OutputError, commit_outputs, parse_batch, report_to_json
from sigma2wazuh.support_analyzer import analyze_batch
from sigma2wazuh.telegram_notifier import notify_summary
from sigma2wazuh.wazuh_generator import convert_from_input, xml_to_string


def _convert_problem_count(report: dict[str, Any]) -> int:
    """conversion FAILED, cộng parse/support FAILED (convert ghi các record đó là SKIPPED)."""
    count = int(report["summary"]["failed"])
    for record in report["records"]:
        if record.get("parse_status") == "FAILED" or record.get("support_status") == "FAILED":
            count += 1
    return count


def build_parser() -> argparse.ArgumentParser:
    """Tạo parser gốc với flag global và các subcommand hiện có."""
    parser = argparse.ArgumentParser(
        prog="sigma2wazuh",
        description="Sigma-to-Wazuh converter (Phase 8: optional Telegram summary).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to YAML config (default: config/default.yaml under project root).",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="Override logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).",
    )

    subparsers = parser.add_subparsers(dest="command")

    validate = subparsers.add_parser(
        "validate-config",
        help="Load and validate the configuration file.",
    )
    validate.set_defaults(func=cmd_validate_config)

    def add_input(name: str, help_text: str) -> argparse.ArgumentParser:
        cmd = subparsers.add_parser(name, help=help_text)
        cmd.add_argument(
            "--input", required=True, type=Path, action="append", dest="inputs",
            help="Sigma rule file or directory. Repeat to add more. Duplicates are ignored.",
        )
        return cmd

    def add_mapping(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument(
            "--field-mapping", type=Path,
            help="Field mapping YAML (default: config/field_mapping.yaml under project root).",
        )

    for name, handler, filename, help_text in (
        ("parse", cmd_parse, "phase2-parse.json",
         "Load Sigma YAML file(s) and parse with pySigma; write JSON report."),
        ("analyze", cmd_analyze, "phase3-support.json",
         "Parse Sigma rules and classify ELIGIBLE/UNSUPPORTED/FAILED; write JSON."),
        ("map", cmd_map, "phase4-ir.json",
         "Analyze then map ELIGIBLE rules to thin IR JSON (no Wazuh XML)."),
    ):
        cmd = add_input(name, help_text)
        cmd.add_argument(
            "--output", type=Path,
            help=f"JSON output path (default: <paths.output>/{filename}).",
        )
        cmd.add_argument(
            "--force", action="store_true",
            help="Overwrite the output file if it already exists.",
        )
        if name == "map":
            add_mapping(cmd)
        cmd.set_defaults(func=handler, filename=filename)

    convert_cmd = add_input(
        "convert", "Map ELIGIBLE rules then generate Wazuh XML + conversion JSON report."
    )
    convert_cmd.add_argument(
        "--output-xml",
        type=Path,
        default=None,
        help="Wazuh XML output (default: <paths.output>/phase5-rules.xml).",
    )
    convert_cmd.add_argument(
        "--output-report",
        type=Path,
        default=None,
        help="JSON report path (default: <paths.output>/phase5-report.json).",
    )
    add_mapping(convert_cmd)
    convert_cmd.add_argument(
        "--force",
        action="store_true",
        help="Overwrite XML and JSON outputs if they already exist.",
    )
    convert_cmd.add_argument(
        "--notify",
        action="store_true",
        help=(
            "After XML and JSON are written, send a plain-text summary to Telegram. "
            "Off unless this flag is set. Reads TELEGRAM_BOT_TOKEN and "
            "TELEGRAM_CHAT_ID from the process environment. Notify errors print "
            "one stderr line and do not change the exit code."
        ),
    )
    convert_cmd.set_defaults(func=cmd_convert)

    return parser


def _command(
    handler: Callable[[argparse.Namespace, ProjectConfig, Logger], int],
) -> Callable[[argparse.Namespace], int]:
    """Cấu hình và xử lý lỗi chung cho các lệnh CLI."""
    @wraps(handler)
    def run(args: argparse.Namespace) -> int:
        try:
            cfg = load_config(args.config)
            level = resolve_level(cli_level=args.log_level, config_level=cfg.logging_level)
            return handler(args, cfg, setup_logging(level))
        except (ConfigError, OutputError) as exc:
            print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        except Exception as exc:
            print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    return run


@_command
def cmd_validate_config(args: argparse.Namespace, cfg: ProjectConfig, logger: Logger) -> int:
    logger.info(
        "Config OK: project=%s rules_root=%s output=%s reports=%s level=%s "
        "wazuh_base=%s if_sid=%s",
        cfg.project_name,
        cfg.rules_root,
        cfg.output_dir,
        cfg.reports_dir,
        cfg.logging_level,
        cfg.wazuh_rule_id_base,
        cfg.wazuh_if_sid,
    )
    print(
        "Config OK: "
        f"project={cfg.project_name} "
        f"rules_root={cfg.rules_root} "
        f"output={cfg.output_dir} "
        f"reports={cfg.reports_dir} "
        f"logging.level={cfg.logging_level} "
        f"wazuh.rule_id_base={cfg.wazuh_rule_id_base} "
        f"wazuh.if_sid={cfg.wazuh_if_sid}"
    )
    return 0


def _mapping_path(args: argparse.Namespace, root: Path) -> Path:
    return (args.field_mapping or root / "config" / "field_mapping.yaml").expanduser()


def _finish(
    logger: Logger, name: str, problems: int, details: str, *, log_details: str | None = None,
) -> int:
    logger.info("%s %s: %s", name, "finished" if problems else "done", log_details or details)
    print(f"{name} {'finished' if problems else 'OK'}: {details}")
    return 3 if problems else 0


def _write_json(
    args: argparse.Namespace, cfg: ProjectConfig, logger: Logger,
    report: dict[str, Any], keys: tuple[str, ...], problems: int,
) -> int:
    path = (args.output or cfg.output_dir / args.filename).expanduser()
    commit_outputs([(path, report_to_json(report))], force=args.force)
    details = " ".join(f"{key}={report['summary'][key]}" for key in keys)
    return _finish(logger, args.command.capitalize(), problems, f"{details} output={path}")


@_command
def cmd_parse(args: argparse.Namespace, cfg: ProjectConfig, logger: Logger) -> int:
    report = parse_batch(args.inputs, path_base=find_project_root())
    keys = ("total", "ok", "failed")
    return _write_json(args, cfg, logger, report, keys, report["summary"]["failed"])


@_command
def cmd_analyze(args: argparse.Namespace, cfg: ProjectConfig, logger: Logger) -> int:
    report = analyze_batch(args.inputs, path_base=find_project_root())
    keys = ("total", "eligible", "unsupported", "failed")
    return _write_json(args, cfg, logger, report, keys, report["summary"]["failed"])


@_command
def cmd_map(args: argparse.Namespace, cfg: ProjectConfig, logger: Logger) -> int:
    root = find_project_root()
    report = map_batch(args.inputs, path_base=root, field_mapping_path=_mapping_path(args, root))
    keys = ("total", "mapped", "skipped_unsupported", "skipped_failed", "map_failed")
    summary = report["summary"]
    problems = summary["map_failed"] + summary["skipped_failed"]
    return _write_json(args, cfg, logger, report, keys, problems)


@_command
def cmd_convert(args: argparse.Namespace, cfg: ProjectConfig, logger: Logger) -> int:
    root = find_project_root()
    xml_path = (args.output_xml or cfg.output_dir / "phase5-rules.xml").expanduser()
    report_path = (args.output_report or cfg.output_dir / "phase5-report.json").expanduser()
    report = convert_from_input(
        args.inputs,
        path_base=root,
        field_mapping_path=_mapping_path(args, root),
        rule_id_base=cfg.wazuh_rule_id_base,
        if_sid=cfg.wazuh_if_sid,
        level_map=cfg.wazuh_level_map,
    )
    commit_outputs(
        [
            (xml_path, xml_to_string(report["xml_root"])),
            (report_path, report_to_json(report)),
        ],
        force=args.force,
    )

    summary = report["summary"]
    problems = _convert_problem_count(report)
    if args.notify:
        notify_summary(report, xml_path=xml_path, report_path=report_path, ok=not problems)

    counts = " ".join(
        f"{key}={summary[key]}" for key in ("total", "success", "unsupported", "failed", "skipped")
    )
    outputs = f"{summary['rule_elements']} xml={xml_path} report={report_path}"
    return _finish(
        logger, "Convert", problems, f"{counts} rule_elements={outputs}",
        log_details=f"{counts} rules={outputs}",
    )


def main(argv: list[str] | None = None) -> int:
    """Điểm vào CLI. Exit 2 do argparse khi cú pháp sai — không bắt SystemExit."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
