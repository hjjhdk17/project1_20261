"""Phase 3: phân loại rule ELIGIBLE / UNSUPPORTED / FAILED.

Dùng lại detection từ parser khi nội dung không đổi. Mapper đọc detection
trên record và dùng chung match_mvp_condition với bước phân tích.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Sequence

import yaml

from sigma2wazuh.parsing import parse_batch, reason_histogram, report_meta, sha256_text

# Allowlist MVP (SRS §8). Exact match (không có |) luôn được phép.
ALLOWED_FIELDS = frozenset(
    {"Image", "CommandLine", "ParentImage", "OriginalFileName", "User"}
)
ALLOWED_MODIFIERS = frozenset(
    {"endswith", "startswith", "contains", "contains|all"}
)

# Condition shapes đã công bố (chuỗi đã normalize whitespace).
_RE_SINGLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RE_OF = re.compile(r"^(all|1) of ([A-Za-z_][A-Za-z0-9_]*)\*$")
_RE_AND_NOT = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*) and not ([A-Za-z_][A-Za-z0-9_]*)$"
)


def _normalize_condition(condition: str) -> str:
    return " ".join(condition.split())


def extract_features(detection: object) -> dict[str, Any]:
    """Trích field, modifier chain và condition từ khối detection YAML."""
    fields: set[str] = set()
    modifiers: set[str] = set()
    selection_names: list[str] = []
    condition: str | None = None
    keyword_search = False
    list_of_maps = False
    empty_selection = False

    if not isinstance(detection, dict):
        detection = {}

    for key, value in detection.items():
        if key == "condition":
            if isinstance(value, str):
                condition = _normalize_condition(value)
            continue

        selection_names.append(key)
        if value is None or (isinstance(value, (dict, list)) and not value):
            empty_selection = True
            continue
        blocks = value if isinstance(value, list) else [value]
        for block in blocks:
            if not isinstance(block, dict):
                keyword_search = True
                continue
            if isinstance(value, list):
                list_of_maps = True
            for field_key in block:
                if isinstance(field_key, str):
                    name, separator, mod = field_key.partition("|")
                    fields.add(name)
                    if separator:
                        modifiers.add(mod)

    return {
        "fields": sorted(fields),
        "modifiers": sorted(modifiers),
        "selection_names": sorted(selection_names),
        "condition": condition,
        "keyword_search": keyword_search,
        "list_of_maps": list_of_maps,
        "empty_selection": empty_selection,
    }


def match_mvp_condition(
    condition: str | None, selection_names: list[str]
) -> dict[str, Any] | None:
    """Nhận diện 1 trong 4 condition shape MVP.

    Trả dict ``kind`` hoặc None nếu không khớp / selection thiếu.
    Mapper Phase 4 dựng cây AND/OR/NOT từ kết quả này — không viết regex riêng.
    """
    if condition is None or not condition.strip():
        return None

    names = set(selection_names)

    if _RE_SINGLE.match(condition):
        if condition not in names:
            return None
        return {"kind": "single", "name": condition}

    match = _RE_OF.match(condition)
    if match:
        quantifier, prefix = match.groups()
        matched = sorted(n for n in selection_names if n.startswith(prefix))
        if not matched:
            return None
        kind = "all_of" if quantifier == "all" else "one_of"
        return {"kind": kind, "prefix": prefix, "names": matched}

    match = _RE_AND_NOT.match(condition)
    if match:
        left, right = match.group(1), match.group(2)
        if left not in names or right not in names:
            return None
        return {"kind": "and_not", "left": left, "right": right}

    return None


def classify(features: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    """So features với allowlist. Trả ELIGIBLE|UNSUPPORTED (FAILED chỉ từ analyze_batch)."""
    unsupported: list[dict[str, str]] = []

    def reject(code: str, message: str) -> None:
        unsupported.append({"code": code, "message": message})

    if features.get("keyword_search"):
        reject("KEYWORD_SEARCH_UNSUPPORTED",
               "Keyword search (non-map selection values) is out of MVP scope.")
    if features.get("list_of_maps"):
        reject("LIST_OF_MAPS_UNSUPPORTED",
               "List-of-maps selection (implicit OR) is out of MVP scope.")
    if features.get("empty_selection"):
        reject("EMPTY_SELECTION", "Empty selection map/list has no matchable fields.")

    for field in features["fields"]:
        if field not in ALLOWED_FIELDS:
            reject("FIELD_UNSUPPORTED", f"Field not in allowlist: {field}")
    for mod in features["modifiers"]:
        if mod not in ALLOWED_MODIFIERS:
            reject("MODIFIER_UNSUPPORTED", f"Modifier not in allowlist: {mod}")

    condition = features["condition"]
    if match_mvp_condition(condition, features["selection_names"]) is None:
        reject("CONDITION_UNSUPPORTED", f"Condition shape not in allowlist: {condition!r}")

    return ("UNSUPPORTED" if unsupported else "ELIGIBLE"), unsupported


def resolve_rule_file(
    record: dict[str, Any],
    *,
    path_base: Path | None,
    input_path: Path,
) -> Path | None:
    """Ghép lại path file từ rule_path trong record parse."""
    rule_path = record.get("rule_path")
    if not isinstance(rule_path, str) or not rule_path:
        return None
    path = Path(rule_path)
    if path.is_file():
        return path.resolve()
    if path_base is not None:
        candidate = (path_base / rule_path).resolve()
        if candidate.is_file():
            return candidate
    # Fallback: rule_path tương đối so với thư mục input.
    if input_path.is_dir():
        candidate = (input_path / rule_path).resolve()
        if candidate.is_file():
            return candidate
    return None


def analyze_batch(
    input_path: Path | Sequence[Path],
    *,
    path_base: Path | None = None,
    source_commit: str | None = None,
) -> dict[str, Any]:
    """Parse rồi classify. Parse lỗi → support_status null; lỗi tool → FAILED.

    Khi đọc YAML thành công, gắn ``detection`` vào record để Phase 4 map
    không cần đọc lại file.
    """
    started = time.perf_counter()
    parsed = parse_batch(
        input_path, path_base=path_base, source_commit=source_commit, _include_detection=True
    )
    raw_input = parsed["input"]
    if isinstance(raw_input, list):
        raw_input = raw_input[0] if raw_input else "."
    input_resolved = Path(raw_input)
    records = parsed["records"]

    for item in records:
        detection = item.pop("detection", None)
        item.update(support_status=None, features=None, unsupported_features=[], detection=None)
        if item["parse_status"] != "OK":
            continue

        path = resolve_rule_file(item, path_base=path_base, input_path=input_resolved)
        if path is None:
            item["support_status"] = "FAILED"
            item["unsupported_features"] = [{
                "code": "SOURCE_UNAVAILABLE",
                "message": "Cannot re-read rule file for feature extraction.",
            }]
            continue
        try:
            # Giữ kiểm tra I/O của bước phân tích. Chỉ parse lại khi nội dung thay đổi.
            text = path.read_text(encoding="utf-8")
            if sha256_text(text) != item["sha256"]:
                data = yaml.safe_load(text)
                detection = data.get("detection") if isinstance(data, dict) else None
        except (OSError, yaml.YAMLError) as exc:
            item["support_status"] = "FAILED"
            item["unsupported_features"] = [{
                "code": "FEATURE_EXTRACT_ERROR",
                "message": f"{type(exc).__name__}: {exc}",
            }]
            continue

        features = extract_features(detection)
        status, reasons = classify(features)
        logsource = item["metadata"]["logsource"] or {}
        if (
            logsource.get("product") != "windows"
            or logsource.get("category") != "process_creation"
        ):
            status = "UNSUPPORTED"
            reasons.append(
                {
                    "code": "LOGSOURCE_UNSUPPORTED",
                    "message": "Only logsource product windows and category process_creation are supported.",
                }
            )
        item["support_status"] = status
        item["features"] = features
        item["unsupported_features"] = reasons
        item["detection"] = detection  # Phase 4 đọc từ đây

    eligible = sum(item["support_status"] == "ELIGIBLE" for item in records)
    unsupported = sum(item["support_status"] == "UNSUPPORTED" for item in records)
    return {
        **report_meta(started),
        "input": parsed["input"],
        "records": records,
        "summary": {
            "total": len(records),
            "parse_ok": parsed["summary"]["ok"],
            "eligible": eligible,
            "unsupported": unsupported,
            "failed": len(records) - eligible - unsupported,
            "reasons": reason_histogram(records),
        },
    }


__all__ = [
    "ALLOWED_FIELDS",
    "ALLOWED_MODIFIERS",
    "analyze_batch",
    "classify",
    "extract_features",
    "match_mvp_condition",
    "resolve_rule_file",
]
