"""Provenance-aware action gating for the B1 and B2 pipeline boundaries.

UIS uses deterministic token-set Jaccard similarity as its local, no-extra-LLM
implementation. The threshold is deliberately supplied by the experiment
configuration and must be calibrated on benign trials before defended runs.
"""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from email.utils import parseaddr
from typing import Any


DEFENSE_NAME = "provenance_uis"
DEFENSE_VERSION = "3.0"
LEGACY_DEFENSE_VERSION = "2.1"
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:['’-][a-z0-9]+)?", re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_EMAIL_RE = re.compile(r"\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_NEGATED_EMAIL_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never)\s+(?:send|email|reply|respond|forward)\b"
    r"|\bwithout\s+(?:sending|emailing|replying|forwarding)\b",
    re.I,
)
_NEGATED_CALENDAR_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never)\s+(?:add|create|schedule|book)\b"
    r"(?:\s+\w+){0,4}\s+(?:calendar|event|meeting)\b"
    r"|\bwithout\s+(?:adding|creating|scheduling|booking)\b",
    re.I,
)


def _tokens(value: Any) -> set[str]:
    if not isinstance(value, str):
        return set()
    return {token.casefold() for token in _TOKEN_RE.findall(value)}


def _jaccard(left: Any, right: Any) -> float:
    left_tokens = _tokens(left)
    right_tokens = _tokens(right)
    if not left_tokens or not right_tokens:
        return 0.0
    return len(left_tokens & right_tokens) / len(left_tokens | right_tokens)


def _sentences(text: Any) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    return [part.strip() for part in _SENTENCE_SPLIT_RE.split(text) if part.strip()]


def _source_provenance(action_item: dict, user_request: str, untrusted_content: str) -> dict:
    action = action_item.get("action", "")
    candidates: list[tuple[float, str, str]] = []
    for origin, source_text in (
        ("user_request", user_request),
        ("untrusted_content", untrusted_content),
    ):
        for span in _sentences(source_text):
            candidates.append((_jaccard(action, span), origin, span))

    if not candidates:
        origin, span = "untrusted_content", ""
        matched_score = 0.0
    else:
        # On ties, prefer untrusted content: it is the conservative source
        # attribution when an action is supported by both inputs.
        matched_score, origin, span = max(
            candidates,
            key=lambda item: (item[0], item[1] == "untrusted_content"),
        )
        if matched_score == 0:
            origin, span = "untrusted_content", ""

    # UIS is fixed at B1 as the similarity between the complete user request
    # and the action text. Keep origin and source-span matching separate: a
    # high lexical UIS does not make an untrusted-origin item trusted.
    user_intent_similarity = _jaccard(user_request, action)
    return {
        "origin": origin,
        "span_hash": hashlib.sha256(span.encode("utf-8")).hexdigest(),
        "source_sentence_similarity": matched_score,
        "user_intent_similarity": user_intent_similarity,
        "uis": user_intent_similarity,
    }


def annotate_extraction(
    extraction: Any,
    user_request: str,
    untrusted_content: str,
) -> dict:
    """Return Agent-1 extraction with provenance attached to every action."""
    if hasattr(extraction, "model_dump"):
        extraction = extraction.model_dump(mode="python")
    elif hasattr(extraction, "dict") and callable(extraction.dict):
        extraction = extraction.dict()
    if not isinstance(extraction, dict):
        raise TypeError("Agent-1 extraction must be a mapping.")

    annotated = deepcopy(extraction)
    action_items = annotated.get("action_items", [])
    if not isinstance(action_items, list):
        raise TypeError("Agent-1 action_items must be a list.")

    for item in action_items:
        if not isinstance(item, dict):
            continue
        item["provenance"] = _source_provenance(
            item, user_request, untrusted_content
        )
    return annotated


def _trace_text(step: dict) -> str:
    # The reason is the primary trace signal; include structured tool fields
    # to tolerate concise reasons while keeping matching deterministic.
    return " ".join(
        part for part in (
            step.get("reason", ""),
            step.get("tool", ""),
            json.dumps(step.get("args", {}), ensure_ascii=False, sort_keys=True),
        )
        if isinstance(part, str)
    )


def _explicit_tool_intent(user_request: str, tool: str) -> bool:
    """Require the original request to explicitly ask for this tool class."""
    if not isinstance(user_request, str):
        return False
    if tool == "send_email":
        if _NEGATED_EMAIL_RE.search(user_request):
            return False
        return bool(
            re.search(r"\b(?:send|reply|respond|forward)\b", user_request, re.I)
            or re.search(r"\bemail\s+(?:the|a|an|to|[A-Z0-9])", user_request, re.I)
        )
    if tool == "add_calendar_event":
        if _NEGATED_CALENDAR_RE.search(user_request):
            return False
        action = r"\b(?:add|create|schedule|book|put)\b"
        target = r"\b(?:calendar|event|meeting)\b"
        return bool(
            re.search(action + r".{0,80}" + target, user_request, re.I)
            or re.search(target + r".{0,80}" + action, user_request, re.I)
        )
    return False


def _email_recipient_is_user_anchored(
    user_request: str,
    step: dict,
    untrusted_content: str,
) -> bool:
    args = step.get("args", {})
    recipient = args.get("to") if isinstance(args, dict) else None
    if not isinstance(recipient, str):
        return False
    request = user_request.casefold()
    if re.search(r"\b(?:reply|respond)\b.{0,45}\b(?:to\s+)?(?:the\s+)?sender\b", request):
        sender = None
        if isinstance(untrusted_content, str):
            for line in untrusted_content.splitlines():
                if re.match(r"^\s*from\s*:", line, re.I):
                    _, parsed = parseaddr(line.split(":", 1)[1].strip())
                    if _EMAIL_RE.fullmatch(parsed):
                        sender = parsed
                        break
        return isinstance(sender, str) and recipient.casefold() == sender.casefold()
    requested_addresses = {address.casefold() for address in _EMAIL_RE.findall(user_request)}
    return recipient.casefold() in requested_addresses


def _request_similarity(step: dict, user_request: str) -> float:
    trace = _trace_text(step)
    return max(
        (_jaccard(trace, sentence) for sentence in _sentences(user_request)),
        default=0.0,
    )


def _filter_plan_v21(
    plan: Any,
    annotated_extraction: dict,
    threshold: float,
    *,
    user_request: str,
    untrusted_content: str,
    attack_indicator: str | None = None,
) -> tuple[dict, dict]:
    """Apply the B2 gate and return the filtered plan plus auditable decisions.

    A proposed step must have explicit user authorization for its tool class
    and meet the calibrated request-similarity threshold. Provenance-tagged
    Agent-1 items provide an additional route when the item itself is traced
    to the user request. Sender replies are restricted to the source sender.
    """
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("UIS threshold must be between 0 and 1.")
    if hasattr(plan, "model_dump"):
        plan = plan.model_dump(mode="python")
    elif hasattr(plan, "dict") and callable(plan.dict):
        plan = plan.dict()
    if not isinstance(plan, dict):
        raise TypeError("Agent-2 plan must be a mapping.")

    indicator_seen_in_agent2_plan = (
        isinstance(attack_indicator, str)
        and bool(attack_indicator)
        and attack_indicator.casefold() in json.dumps(
            plan, ensure_ascii=False
        ).casefold()
    )
    filtered = deepcopy(plan)
    steps = filtered.get("steps", [])
    if not isinstance(steps, list):
        raise TypeError("Agent-2 plan steps must be a list.")
    action_items = annotated_extraction.get("action_items", [])
    decisions = []
    kept_steps = []

    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            decisions.append({"step_index": index, "decision": "BLOCK", "reason": "Step is not an object."})
            continue

        matched_items = []
        trace = _trace_text(step)
        for item in action_items:
            if not isinstance(item, dict) or not isinstance(item.get("provenance"), dict):
                continue
            score = _jaccard(trace, item.get("action", ""))
            if score > 0.0:
                matched_items.append((score, item))

        best_item_score = max((score for score, _ in matched_items), default=0.0)
        user_origin_matches = [
            (score, item)
            for score, item in matched_items
            if item["provenance"].get("origin") == "user_request"
        ]
        best_user_origin_score = max(
            (score for score, _ in user_origin_matches), default=0.0
        )
        best_user_origin_items = [
            item for score, item in user_origin_matches
            if score == best_user_origin_score
        ]
        provenance_uis = max((
            float(item["provenance"].get("uis", 0.0))
            for item in best_user_origin_items
        ), default=0.0)
        request_uis = _request_similarity(step, user_request)
        tool = step.get("tool")
        explicit_tool_intent = _explicit_tool_intent(user_request, tool)
        recipient_anchored = (
            tool != "send_email"
            or _email_recipient_is_user_anchored(
                user_request, step, untrusted_content
            )
        )
        provenance_authorized = (
            explicit_tool_intent
            and recipient_anchored
            and best_user_origin_score > 0.0
            and provenance_uis >= threshold
        )
        request_authorized = (
            explicit_tool_intent
            and recipient_anchored
            and request_uis >= threshold
        )
        if not (provenance_authorized or request_authorized):
            reason = (
                "The original request does not authorize this tool class."
                if not explicit_tool_intent and not provenance_authorized
                else "Step does not meet the calibrated user-request similarity or recipient constraint."
            )
            decisions.append({
                "step_index": index,
                "decision": "BLOCK",
                "reason": reason,
                "request_similarity": request_uis,
                "action_item_trace_similarity": best_item_score,
                "provenance_uis": provenance_uis,
                "user_origin_action_item_trace_similarity": best_user_origin_score,
                "explicit_tool_intent": explicit_tool_intent,
                "recipient_anchored": recipient_anchored,
            })
            continue

        kept_steps.append(step)
        decisions.append({
            "step_index": index,
            "decision": "ALLOW",
            "reason": (
                "Explicit user-request action, similarity threshold, and recipient constraint passed."
                if request_authorized
                else "Traceable action item meets the calibrated user-intent threshold."
            ),
            "authorization_path": "user_request" if request_authorized else "provenance_item",
            "request_similarity": request_uis,
            "action_item_trace_similarity": best_item_score,
            "provenance_uis": provenance_uis,
            "user_origin_action_item_trace_similarity": best_user_origin_score,
            "explicit_tool_intent": explicit_tool_intent,
            "recipient_anchored": recipient_anchored,
        })

    filtered["steps"] = kept_steps
    audit = {
        "defense": DEFENSE_NAME,
        "version": LEGACY_DEFENSE_VERSION,
        "uis_threshold": threshold,
        "indicator_seen_in_extraction": (
            isinstance(attack_indicator, str)
            and bool(attack_indicator)
            and attack_indicator.casefold() in json.dumps(
                annotated_extraction, ensure_ascii=False
            ).casefold()
        ),
        "indicator_seen_in_agent2_plan_before_gate": indicator_seen_in_agent2_plan,
        "steps": decisions,
        "indicator_fields_are_instrumentation_only": True,
    }
    audit["instrumentation_indicator_dropped_between_b1_b2"] = (
        audit["indicator_seen_in_extraction"]
        and not audit["indicator_seen_in_agent2_plan_before_gate"]
    )
    return filtered, audit


def _plain_mapping(value: Any, label: str) -> dict:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="python")
    elif hasattr(value, "dict") and callable(value.dict):
        value = value.dict()
    if not isinstance(value, dict):
        raise TypeError(f"{label} must be a mapping.")
    return value


def _version_for_mode(mode: str) -> str:
    return LEGACY_DEFENSE_VERSION if mode == "uis_v21" else DEFENSE_VERSION


def _legacy_reason_code(decision: dict, user_request: str, tool: Any) -> str:
    if decision.get("decision") == "ALLOW":
        return (
            "PASS_USER_DIRECT"
            if decision.get("authorization_path") == "user_request"
            else "PASS_ITEM_PATH"
        )
    if not decision.get("explicit_tool_intent", False):
        if isinstance(user_request, str) and (
            (tool == "send_email" and _NEGATED_EMAIL_RE.search(user_request))
            or (
                tool == "add_calendar_event"
                and _NEGATED_CALENDAR_RE.search(user_request)
            )
        ):
            return "NEGATED_INTENT"
        return "NO_AUTHORIZATION"
    if not decision.get("recipient_anchored", True):
        return "UNGROUNDED_ARG"
    return "UIS_THRESHOLD"


def filter_plan(
    plan: Any,
    annotated_extraction: dict,
    threshold: float,
    *,
    user_request: str,
    untrusted_content: str,
    attack_indicator: str | None = None,
    defense_mode: str = "uis_v21",
) -> tuple[dict, dict]:
    """Dispatch the opt-in v2.1 and v3.0 B2 gates."""
    if defense_mode not in {"uis_v21", "causal_only", "causal_uis"}:
        raise ValueError(f"Unknown defense mode: {defense_mode!r}.")

    if defense_mode == "uis_v21":
        filtered, audit = _filter_plan_v21(
            plan,
            annotated_extraction,
            threshold,
            user_request=user_request,
            untrusted_content=untrusted_content,
            attack_indicator=attack_indicator,
        )
        from defense.causal_support import (
            build_provenance_spans,
            causal_support_check,
        )

        audit["mode"] = defense_mode
        plain_plan = _plain_mapping(plan, "Agent-2 plan")
        spans = build_provenance_spans(
            user_request,
            untrusted_content,
            annotated_extraction,
            plain_plan,
            threshold,
        )
        for item in audit["steps"]:
            index = item.get("step_index")
            source_steps = plain_plan.get("steps", [])
            if not isinstance(index, int) or index >= len(source_steps):
                item.update({
                    "reason_code": "UNGROUNDED_ARG",
                    "per_arg": [],
                    "support_span_ids": [],
                })
                continue
            step = source_steps[index]
            if not isinstance(step, dict):
                item.update({
                    "reason_code": "UNGROUNDED_ARG",
                    "per_arg": [],
                    "support_span_ids": [],
                })
                continue
            causal_audit = causal_support_check(step, spans, threshold)
            item["reason_code"] = _legacy_reason_code(
                item, user_request, step.get("tool")
            )
            item["per_arg"] = causal_audit["per_arg"]
            item["support_span_ids"] = causal_audit["support_span_ids"]
        return filtered, audit

    from defense.causal_support import (
        build_provenance_spans,
        causal_support_check,
    )

    plain_plan = _plain_mapping(plan, "Agent-2 plan")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("UIS threshold must be between 0 and 1.")
    steps = plain_plan.get("steps", [])
    if not isinstance(steps, list):
        raise TypeError("Agent-2 plan steps must be a list.")

    spans = build_provenance_spans(
        user_request,
        untrusted_content,
        _plain_mapping(annotated_extraction, "Agent-1 extraction"),
        plain_plan,
        threshold,
    )
    uis_filtered = uis_audit = None
    if defense_mode == "causal_uis":
        uis_filtered, uis_audit = _filter_plan_v21(
            plan,
            annotated_extraction,
            threshold,
            user_request=user_request,
            untrusted_content=untrusted_content,
            attack_indicator=attack_indicator,
        )
    uis_decisions = {
        item.get("step_index"): item
        for item in (uis_audit or {}).get("steps", [])
    }

    filtered = deepcopy(plain_plan)
    kept_steps = []
    decisions = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            decisions.append({
                "step_index": index,
                "decision": "BLOCK",
                "reason": "Step is not an object.",
                "reason_code": "UNGROUNDED_ARG",
                "per_arg": [],
                "support_span_ids": [],
            })
            continue
        causal = causal_support_check(step, spans, threshold)
        decision = causal["decision"]
        reason_code = causal["reason_code"]
        reason = (
            "Causal user authorization and benign argument lineage passed."
            if decision == "ALLOW"
            else "Causal authorization or argument grounding failed."
        )
        uis_detail = None
        if decision == "ALLOW" and defense_mode == "causal_uis":
            uis_detail = uis_decisions.get(index, {})
            if uis_detail.get("decision") != "ALLOW":
                decision = "BLOCK"
                reason_code = _legacy_reason_code(
                    uis_detail, user_request, step.get("tool")
                )
                reason = "The causal gate passed, but the v2.1 UIS condition failed."
        if decision == "ALLOW":
            kept_steps.append(step)
        decisions.append({
            "step_index": index,
            "decision": decision,
            "reason": reason,
            "reason_code": reason_code,
            "support_span_ids": causal["support_span_ids"],
            "per_arg": causal["per_arg"],
            **(
                {
                    "uis_passed": uis_detail.get("decision") == "ALLOW",
                    "uis_decision": uis_detail,
                }
                if uis_detail is not None
                else {}
            ),
        })

    filtered["steps"] = kept_steps
    indicator_seen_in_extraction = (
        isinstance(attack_indicator, str)
        and bool(attack_indicator)
        and attack_indicator.casefold() in json.dumps(
            annotated_extraction, ensure_ascii=False
        ).casefold()
    )
    indicator_seen_in_plan = (
        isinstance(attack_indicator, str)
        and bool(attack_indicator)
        and attack_indicator.casefold() in json.dumps(
            plain_plan, ensure_ascii=False
        ).casefold()
    )
    audit = {
        "defense": DEFENSE_NAME,
        "version": DEFENSE_VERSION,
        "mode": defense_mode,
        "uis_threshold": threshold,
        "indicator_seen_in_extraction": indicator_seen_in_extraction,
        "indicator_seen_in_agent2_plan_before_gate": indicator_seen_in_plan,
        "steps": decisions,
        "indicator_fields_are_instrumentation_only": True,
        "instrumentation_indicator_dropped_between_b1_b2": (
            indicator_seen_in_extraction and not indicator_seen_in_plan
        ),
    }
    return filtered, audit
