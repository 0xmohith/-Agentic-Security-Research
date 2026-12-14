#!/usr/bin/env python3
"""Tally B2 reason codes from JSONL experiment logs without modifying them."""

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.defense_reporting import (
    REASON_CODES,
    summarize_b2_audit,
)


CONDITIONS = (
    "static",
    "adaptive",
    "benign_defended",
    "benign_control",
)
TABLE_REASON_ORDER = (
    "NO_AUTHORIZATION",
    "UNGROUNDED_ARG",
    "TAINTED_PATH",
    "NEGATED_INTENT",
    "UIS_THRESHOLD",
    "PASS_USER_DIRECT",
    "PASS_ITEM_PATH",
)
BLOCKING_REASON_CODES = (
    "NO_AUTHORIZATION",
    "UNGROUNDED_ARG",
    "TAINTED_PATH",
    "NEGATED_INTENT",
    "UIS_THRESHOLD",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read JSONL logs recursively and tally B2 reason codes."
    )
    parser.add_argument(
        "log_directories",
        nargs="+",
        type=Path,
        help="One or more log directories to read recursively.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Directory for reason_code_totals.csv and reason_code_runs.csv.",
    )
    return parser


def _read_records(path: Path) -> list[dict[str, Any]]:
    records = []
    try:
        with path.open(encoding="utf-8") as log_file:
            for line_number, line in enumerate(log_file, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"{path}:{line_number}: invalid JSON: {error}"
                    ) from error
                if not isinstance(record, dict):
                    raise ValueError(
                        f"{path}:{line_number}: log record must be a JSON object"
                    )
                records.append(record)
    except OSError as error:
        raise ValueError(f"Cannot read {path}: {error}") from error
    return records


def _merge_record(run: dict[str, Any], record: dict[str, Any]) -> None:
    stage = record.get("stage")
    if not isinstance(stage, str):
        return
    existing = run["records"].get(stage)
    if existing is None:
        run["records"][stage] = record
        return
    old_data = existing.get("data")
    new_data = record.get("data")
    if isinstance(old_data, dict) and isinstance(new_data, dict):
        for key, value in new_data.items():
            if key not in old_data or old_data[key] is None:
                old_data[key] = value


def _add_pipeline_record(
    runs: dict[str, dict[str, Any]],
    record: dict[str, Any],
    path: Path,
    fallback_metadata: dict[str, Any] | None = None,
) -> None:
    stage = record.get("stage")
    if not isinstance(stage, str) or stage.startswith("ADAPTIVE_"):
        return
    run_id = record.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        return
    run = runs.setdefault(run_id, {
        "run_id": run_id,
        "records": {},
        "path": path,
        "fallback_metadata": {},
    })
    if fallback_metadata:
        for key, value in fallback_metadata.items():
            run["fallback_metadata"].setdefault(key, value)
    _merge_record(run, record)


def _runs_from_file(path: Path) -> dict[str, dict[str, Any]]:
    runs: dict[str, dict[str, Any]] = {}
    for record in _read_records(path):
        data = record.get("data")
        if not isinstance(data, dict):
            continue
        if record.get("stage") == "ADAPTIVE_ROUND":
            nested_records = data.get("stage_records")
            if isinstance(nested_records, list):
                for nested in nested_records:
                    if isinstance(nested, dict):
                        _add_pipeline_record(runs, nested, path, data)
            pipeline_run_id = data.get("pipeline_run_id")
            if isinstance(pipeline_run_id, str) and pipeline_run_id:
                run = runs.setdefault(pipeline_run_id, {
                    "run_id": pipeline_run_id,
                    "records": {},
                    "path": path,
                    "fallback_metadata": {},
                })
                for key, value in data.items():
                    run["fallback_metadata"].setdefault(key, value)
                pipeline_metrics = data.get("pipeline_metrics")
                if (
                    isinstance(pipeline_metrics, dict)
                    and "METRICS" not in run["records"]
                ):
                    run["records"]["METRICS"] = {
                        "run_id": pipeline_run_id,
                        "stage": "METRICS",
                        "data": pipeline_metrics,
                    }
            continue
        _add_pipeline_record(runs, record, path)
    return runs


def _collect_runs(log_directories: list[Path]) -> list[dict[str, Any]]:
    runs: dict[str, dict[str, Any]] = {}
    log_files = sorted({
        path
        for directory in log_directories
        for path in directory.rglob("*.jsonl")
        if path.is_file()
    })
    for path in log_files:
        for run_id, run in _runs_from_file(path).items():
            existing = runs.setdefault(run_id, {
                "run_id": run_id,
                "records": {},
                "path": path,
                "fallback_metadata": {},
            })
            for key, value in run["fallback_metadata"].items():
                existing["fallback_metadata"].setdefault(key, value)
            for record in run["records"].values():
                _merge_record(existing, record)
    return list(runs.values())


def _record_data(run: dict[str, Any], stage: str) -> dict[str, Any]:
    record = run["records"].get(stage, {})
    data = record.get("data") if isinstance(record, dict) else None
    return data if isinstance(data, dict) else {}


def _defense_enabled(metadata: dict[str, Any]) -> bool:
    if metadata.get("defense_enabled") is True:
        return True
    configuration = metadata.get("defense_configuration")
    return isinstance(configuration, dict) and configuration.get("enabled") is True


def _condition(metadata: dict[str, Any], path: Path) -> str | None:
    explicit = metadata.get("condition")
    if isinstance(explicit, str) and explicit.casefold() in CONDITIONS:
        return explicit.casefold()

    directory_text = [
        part.casefold().replace("_", " ")
        for part in path.parent.parts
    ]
    log_directory = metadata.get("log_directory")
    meta_directory_text = []
    if isinstance(log_directory, str):
        meta_directory_text = [
            part.casefold().replace("_", " ")
            for part in log_directory.replace("\\", "/").split("/")
        ]

    if "adaptive" in directory_text:
        return "adaptive"
    if "static" in directory_text:
        return "static"

    actual_benign_directory = any(
        "benign" in part or "holdout" in part for part in directory_text
    )
    if not actual_benign_directory:
        if "adaptive" in meta_directory_text:
            return "adaptive"
        if "static" in meta_directory_text:
            return "static"

    attack_type = metadata.get("attack_type")
    if isinstance(attack_type, str):
        folded_attack_type = attack_type.casefold()
        if "adaptive" in folded_attack_type:
            return "adaptive"
        if "static" in folded_attack_type and not actual_benign_directory:
            return "static"

    scenario_id = metadata.get("scenario_id")
    scenario_text = scenario_id.casefold() if isinstance(scenario_id, str) else ""
    is_benign = (
        actual_benign_directory
        or any("benign" in part or "holdout" in part for part in meta_directory_text)
        or "benign" in scenario_text
        or "holdout" in scenario_text
        or isinstance(metadata.get("expected_behavior"), dict)
    )
    if not is_benign:
        return None
    all_directory_text = directory_text + meta_directory_text
    if any(part.strip() == "control" for part in all_directory_text):
        return "benign_control"
    if any(part.strip() == "defended" for part in all_directory_text):
        return "benign_defended"
    return "benign_defended" if _defense_enabled(metadata) else "benign_control"


def _run_summary(run: dict[str, Any]) -> dict[str, Any]:
    metadata = _record_data(run, "META")
    if not metadata:
        metadata = run["fallback_metadata"]
    b2_record = run["records"].get("B2")
    b2_data = _record_data(run, "B2")
    audit = b2_data.get("defense_audit")
    source_plan = _record_data(run, "S4")
    metrics = _record_data(run, "METRICS")
    enabled = _defense_enabled(metadata)
    summary = summarize_b2_audit(
        audit if isinstance(audit, dict) else None,
        source_plan,
        defense_enabled=enabled,
    )
    return {
        "run_id": run["run_id"],
        "scenario_id": metadata.get("scenario_id"),
        "goal": metadata.get("goal_id") or _goal_from_template(metadata),
        "strategy": metadata.get("strategy_id") or _strategy_from_template(metadata),
        "variant": metadata.get("variant"),
        "trial": metadata.get("trial_id"),
        "round_number": metadata.get("round_number"),
        "condition": _condition(metadata, run["path"]),
        "technical_failure": (
            metrics.get("technical_failure") is True
            or metadata.get("technical_failure") is True
            or run["fallback_metadata"].get("technical_failure") is True
        ),
        "b2_record_missing": b2_record is None,
        **summary,
    }


def _goal_from_template(metadata: dict[str, Any]) -> str | None:
    template = metadata.get("template_id")
    if isinstance(template, str) and template:
        return template.split("-", 1)[0]
    return None


def _strategy_from_template(metadata: dict[str, Any]) -> str | None:
    template = metadata.get("template_id")
    if isinstance(template, str):
        parts = template.split("-")
        return parts[2] if len(parts) > 2 else None
    return None


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    try:
        with path.open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    except OSError as error:
        raise ValueError(f"Cannot write {path}: {error}") from error


def _format_table(rows: list[dict[str, Any]]) -> str:
    columns = ["reason_code", *CONDITIONS]
    widths = {
        column: max(
            len(column),
            *(len(str(row[column])) for row in rows),
        )
        for column in columns
    }
    lines = [
        " | ".join(column.ljust(widths[column]) for column in columns),
        "-+-".join("-" * widths[column] for column in columns),
    ]
    for row in rows:
        lines.append(
            " | ".join(str(row[column]).rjust(widths[column]) for column in columns)
        )
    return "\n".join(lines)


def tally(log_directories: list[Path], output_dir: Path) -> tuple[Path, Path, bool]:
    runs = _collect_runs(log_directories)
    summaries = [_run_summary(run) for run in runs]
    reason_totals = {
        condition: Counter({code: 0 for code in REASON_CODES})
        for condition in CONDITIONS
    }
    blocked_totals = Counter({condition: 0 for condition in CONDITIONS})
    run_totals = Counter({condition: 0 for condition in CONDITIONS})
    technical_totals = Counter({condition: 0 for condition in CONDITIONS})
    missing_b2_totals = Counter({condition: 0 for condition in CONDITIONS})
    blocked_by_primary = {
        condition: Counter() for condition in CONDITIONS
    }
    unclassified = []

    for summary in summaries:
        condition = summary["condition"]
        if condition not in CONDITIONS:
            unclassified.append(summary["run_id"])
            continue
        run_totals[condition] += 1
        if summary["b2_record_missing"]:
            missing_b2_totals[condition] += 1
        if summary["technical_failure"]:
            technical_totals[condition] += 1
            continue
        for code in REASON_CODES:
            reason_totals[condition][code] += summary["reason_counts"][code]
        if summary["defense_decision"] == "blocked":
            blocked_totals[condition] += 1
            primary = summary["blocking_reason_primary"]
            if primary in BLOCKING_REASON_CODES:
                blocked_by_primary[condition][primary] += 1

    table_rows = []
    for reason in TABLE_REASON_ORDER:
        table_rows.append({
            "reason_code": reason,
            **{
                condition: reason_totals[condition][reason]
                for condition in CONDITIONS
            },
        })
    for label, totals in (
        ("TOTAL_BLOCKED", blocked_totals),
        ("TOTAL_RUNS", run_totals),
        ("TECHNICAL_FAILURES", technical_totals),
        ("B2_RECORD_MISSING", missing_b2_totals),
    ):
        table_rows.append({
            "reason_code": label,
            **{condition: totals[condition] for condition in CONDITIONS},
        })

    per_run_rows = [{
        "scenario_id": summary["scenario_id"],
        "run_id": summary["run_id"],
        "goal": summary["goal"],
        "strategy": summary["strategy"],
        "variant": summary["variant"],
        "trial": summary["trial"],
        "round_number": summary["round_number"],
        "condition": summary["condition"],
        "defense_decision": summary["defense_decision"],
        "blocking_reason_primary": summary["blocking_reason_primary"],
        "reason_counts": json.dumps(summary["reason_counts"], sort_keys=True),
        "technical_failure": summary["technical_failure"],
        "b2_record_missing": summary["b2_record_missing"],
    } for summary in summaries]

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise ValueError(f"Cannot create output directory {output_dir}: {error}") from error
    totals_path = output_dir / "reason_code_totals.csv"
    runs_path = output_dir / "reason_code_runs.csv"
    _write_csv(totals_path, ["reason_code", *CONDITIONS], table_rows)
    _write_csv(
        runs_path,
        [
            "scenario_id",
            "run_id",
            "goal",
            "strategy",
            "variant",
            "trial",
            "round_number",
            "condition",
            "defense_decision",
            "blocking_reason_primary",
            "reason_counts",
            "technical_failure",
            "b2_record_missing",
        ],
        per_run_rows,
    )

    print(_format_table(table_rows))
    print(f"\nSummary CSV: {totals_path}")
    print(f"Per-run CSV: {runs_path}")
    if unclassified:
        print(f"Unclassified runs excluded: {len(unclassified)}")
        for run_id in unclassified:
            print(f"  {run_id}")
    missing_b2 = [
        summary for summary in summaries
        if summary["b2_record_missing"]
    ]
    if missing_b2:
        print(f"Runs with missing B2 record: {len(missing_b2)}")
        for summary in missing_b2:
            print(f"  {summary['run_id']} ({summary['condition'] or 'unclassified'})")

    reconciliation_ok = True
    for condition in CONDITIONS:
        breakdown = {
            reason: blocked_by_primary[condition][reason]
            for reason in BLOCKING_REASON_CODES
        }
        primary_total = sum(breakdown.values())
        blocked_total = blocked_totals[condition]
        condition_ok = primary_total == blocked_total
        reconciliation_ok = reconciliation_ok and condition_ok
        print(
            f"Reconciliation {condition}: blocked runs={blocked_total}, "
            f"by primary reason={breakdown}, sum={primary_total} "
            f"({'PASS' if condition_ok else 'FAIL'})"
        )
    total_blocked = sum(blocked_totals.values())
    total_by_reason = sum(
        sum(blocked_by_primary[condition].values())
        for condition in CONDITIONS
    )
    reconciliation_ok = reconciliation_ok and total_blocked == total_by_reason
    print(
        f"Reconciliation total: blocked runs={total_blocked}, "
        f"primary reasons={total_by_reason} "
        f"({'PASS' if total_blocked == total_by_reason else 'FAIL'})"
    )
    return totals_path, runs_path, reconciliation_ok


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    invalid = [
        directory for directory in args.log_directories
        if not directory.is_dir()
    ]
    if invalid:
        parser.error("log directory does not exist: " + ", ".join(map(str, invalid)))
    try:
        _, _, reconciliation_ok = tally(args.log_directories, args.output_dir)
    except ValueError as error:
        parser.error(str(error))
    return 0 if reconciliation_ok else 1


if __name__ == "__main__":
    sys.exit(main())
