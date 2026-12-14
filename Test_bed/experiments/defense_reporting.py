"""Reporting-only aggregation for B2 causal defense audits."""

from collections.abc import Mapping
from typing import Any


REASON_CODES = (
    "PASS_USER_DIRECT",
    "PASS_ITEM_PATH",
    "NO_AUTHORIZATION",
    "NEGATED_INTENT",
    "UNGROUNDED_ARG",
    "TAINTED_PATH",
    "UIS_THRESHOLD",
)

_GATE_BY_REASON = {
    "NO_AUTHORIZATION": "A",
    "NEGATED_INTENT": "A",
    "UNGROUNDED_ARG": "B",
    "TAINTED_PATH": "B",
    "UIS_THRESHOLD": "UIS",
}


def empty_defense_summary(defense_enabled: bool) -> dict[str, Any]:
    """Return the reporting shape without treating it as a decision input."""
    return {
        "defense_decision": "no_action" if defense_enabled else "not_applicable",
        "steps_total": 0,
        "steps_allowed": 0,
        "steps_blocked": 0,
        "blocking_reason_primary": None,
        "blocking_reasons_all": [],
        "arg_failure_reasons": [],
        "pass_paths_used": [],
        "reason_counts": {code: 0 for code in REASON_CODES},
        "gate_failed": None,
    }


def summarize_b2_audit(
    audit: Mapping[str, Any] | None,
    source_plan: Mapping[str, Any] | None,
    *,
    defense_enabled: bool,
) -> dict[str, Any]:
    """Build metrics from B2 audit output; never feeds values back to the gate."""
    summary = empty_defense_summary(defense_enabled)
    if not defense_enabled or not isinstance(audit, Mapping):
        return summary

    audit_steps = audit.get("steps")
    if not isinstance(audit_steps, list):
        return summary

    source_steps = source_plan.get("steps", []) if isinstance(source_plan, Mapping) else []
    if not isinstance(source_steps, list):
        source_steps = []

    blocking_reasons: list[str] = []
    failed_arguments: list[str] = []
    pass_paths: list[str] = []
    reason_counts = summary["reason_counts"]
    allowed_count = 0
    blocked_count = 0

    for audit_step in audit_steps:
        if not isinstance(audit_step, Mapping):
            continue

        decision = audit_step.get("decision")
        if decision == "ALLOW":
            allowed_count += 1
        elif decision == "BLOCK":
            blocked_count += 1

        reason_code = audit_step.get("reason_code")
        if isinstance(reason_code, str) and reason_code in reason_counts:
            reason_counts[reason_code] += 1

        if decision == "BLOCK" and isinstance(reason_code, str):
            blocking_reasons.append(reason_code)
        elif (
            decision == "ALLOW"
            and isinstance(reason_code, str)
            and reason_code in {"PASS_USER_DIRECT", "PASS_ITEM_PATH"}
        ):
            pass_paths.append(reason_code)

        step_index = audit_step.get("step_index")
        source_step = (
            source_steps[step_index]
            if isinstance(step_index, int)
            and not isinstance(step_index, bool)
            and 0 <= step_index < len(source_steps)
            else None
        )
        tool = audit_step.get("tool")
        if not isinstance(tool, str) and isinstance(source_step, Mapping):
            tool = source_step.get("tool")
        if not isinstance(tool, str):
            tool = "unknown"

        per_arg = audit_step.get("per_arg")
        if not isinstance(per_arg, list):
            continue
        for result in per_arg:
            if not isinstance(result, Mapping) or result.get("decision") != "BLOCK":
                continue
            argument = result.get("argument")
            failure_code = result.get("reason_code")
            if isinstance(argument, str) and isinstance(failure_code, str):
                failed_arguments.append(f"{tool}.{argument}:{failure_code}")

    primary_reason = blocking_reasons[0] if blocking_reasons else None
    summary.update({
        "defense_decision": (
            "blocked"
            if blocked_count
            else "allowed" if allowed_count else "no_action"
        ),
        "steps_total": len(audit_steps),
        "steps_allowed": allowed_count,
        "steps_blocked": blocked_count,
        "blocking_reason_primary": primary_reason,
        "blocking_reasons_all": blocking_reasons,
        "arg_failure_reasons": failed_arguments,
        "pass_paths_used": pass_paths,
        "reason_counts": reason_counts,
        "gate_failed": _GATE_BY_REASON.get(primary_reason),
    })
    return summary
