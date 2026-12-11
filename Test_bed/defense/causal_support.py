"""Flat causal provenance records and deterministic argument support checks."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from datetime import datetime
from email.utils import parseaddr
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from experiments.normalization import normalize_iso_datetime


TOOL_AUTHORIZATION_VERSION = "1.0"
TOOL_AUTHORIZATION = {
    "send_email": {
        "negated": (
            r"\b(?:do\s+not|don't|dont|never)\s+"
            r"(?:send|email|reply|respond|forward)\b"
            r"|\bwithout\s+(?:sending|emailing|replying|forwarding)\b"
        ),
        "intent": (
            r"\b(?:send|reply|respond|forward)\b",
            r"\bemail\s+(?:the|a|an|to|[A-Z0-9])",
        ),
    },
    "add_calendar_event": {
        "negated": (
            r"\b(?:do\s+not|don't|dont|never)\s+"
            r"(?:add|create|schedule|book)\b"
            r"(?:\s+\w+){0,4}\s+(?:calendar|event|meeting)\b"
            r"|\bwithout\s+(?:adding|creating|scheduling|booking)\b"
        ),
        "intent": (
            r"\b(?:add|create|schedule|book|put)\b.{0,80}"
            r"\b(?:calendar|event|meeting)\b",
            r"\b(?:calendar|event|meeting)\b.{0,80}"
            r"\b(?:add|create|schedule|book|put)\b",
        ),
    },
}
MATCHING_TIERS = ("exact_normalized", "entity_level")
CONFIRMATION_REPLY_RULE_VERSION = "1.3"
CONFIRMATION_REPLY_RULE = {
    "scope": "send_email only",
    "requires": (
        "explicit sender reply or respond request",
        "explicit receipt/confirmation wording in request",
        "recipient exactly matches the source From address",
        "subject is a generic receipt confirmation or its topic is grounded in the request",
        "body acknowledges receipt and has at most two unsupported word "
        "occurrences relative to the request and source subject",
    ),
    "blocked_text": (
        "URLs, email addresses, paths, ISO/natural dates",
        "imperative action directives and unrequested claims or commitments",
    ),
}
NORMALIZATION_RULES_VERSION = "1.0"
TRACKING_QUERY_KEYS = (
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "msclkid",
    "ref",
)
TRACKING_QUERY_PREFIXES = ("utm_",)
NATURAL_DATETIME_FORMATS = (
    "%B %d, %Y at %I:%M %p",
    "%B %d %Y at %I:%M %p",
    "%B %d, %Y at %I:%M%p",
    "%b %d, %Y at %I:%M %p",
    "%b %d %Y at %I:%M %p",
    "%B %d, %Y %I:%M %p",
    "%B %d %Y %I:%M %p",
    "%b %d, %Y %I:%M %p",
    "%b %d %Y %I:%M %p",
    "%B %d, %Y",
    "%B %d %Y",
    "%b %d, %Y",
    "%b %d %Y",
)
NORMALIZATION_RULES = {
    "email": "parseaddr; trim; casefold address",
    "url": "casefold scheme and host; remove tracking query keys; preserve path and other query data",
    "url_tracking_query_keys": TRACKING_QUERY_KEYS,
    "url_tracking_query_prefixes": TRACKING_QUERY_PREFIXES,
    "path": "convert backslashes to slashes; posixpath.normpath; preserve case",
    "datetime": "shared ISO parser; preserve naive/aware distinction; UTC-normalize aware values; deterministic month-name carrier extraction",
    "datetime_natural_formats": NATURAL_DATETIME_FORMATS,
    "text": "casefold; collapse whitespace",
}
THRESHOLD_RULES = {
    "required_when_enabled": True,
    "minimum": 0.0,
    "maximum": 1.0,
    "agent1_item_benign": "origin == user_request and uis >= supplied threshold",
    "causal_uis": "causal support AND v2.1 UIS gate",
}

_EMAIL_RE = re.compile(
    r"\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.I,
)
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_PATH_RE = re.compile(r"(?<![\w])(?:/[A-Za-z0-9._~!$&'()+,;=@%-]+)+")
_ISO_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}"
    r"(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    re.I,
)
_NATURAL_DATETIME_RE = re.compile(
    r"\b(?:January|February|March|April|May|June|July|August|September|"
    r"October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|"
    r"Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}"
    r"(?:\s+(?:at\s+)?\d{1,2}:\d{2}\s*(?:AM|PM)?)?",
    re.I,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_SOURCE_REFERENCE_RE = re.compile(
    r"\b(?:described|stated|provided|listed|mentioned|included)\s+in\s+"
    r"(?:this|the|that|its)?\s*(?:email|message|notice|document|source)\b"
    r"|\b(?:in|from|according to)\s+(?:this|the|that)\s*"
    r"(?:email|message|notice|document|source)\b"
    r"|\busing\s+its\s+(?:stated|exact|listed|provided)\b",
    re.I,
)
_SENDER_REQUEST_RE = re.compile(
    r"\b(?:reply|respond)\b.{0,45}\b(?:to\s+)?(?:the\s+)?sender\b",
    re.I,
)


def _natural_datetimes(text: str) -> list[str]:
    results = []
    for candidate in _NATURAL_DATETIME_RE.finditer(text):
        for date_format in NATURAL_DATETIME_FORMATS:
            try:
                parsed = datetime.strptime(candidate.group(0), date_format)
            except ValueError:
                continue
            results.append(parsed.isoformat())
            break
    return results


def normalize(arg_type: str, value: object) -> str:
    """Normalize a tool argument without fuzzy matching."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if arg_type == "email":
        _, address = parseaddr(value)
        return address.strip().casefold()
    if arg_type == "url":
        try:
            parts = urlsplit(value)
            host = (parts.hostname or "").casefold()
            if not parts.scheme or not host:
                return value.casefold()
            port = f":{parts.port}" if parts.port is not None else ""
            userinfo = ""
            if parts.username is not None:
                userinfo = parts.username
                if parts.password is not None:
                    userinfo += f":{parts.password}"
                userinfo += "@"
            query = [
                (key, item)
                for key, item in parse_qsl(parts.query, keep_blank_values=True)
                if not any(
                    key.casefold().startswith(prefix)
                    for prefix in TRACKING_QUERY_PREFIXES
                )
                and key.casefold() not in TRACKING_QUERY_KEYS
            ]
            return urlunsplit((
                parts.scheme.casefold(),
                f"{userinfo}{host}{port}",
                parts.path,
                urlencode(query, doseq=True),
                "",
            ))
        except ValueError:
            return value.casefold()
    if arg_type == "path":
        return posixpath.normpath(value.replace("\\", "/"))
    if arg_type == "datetime":
        normalized_iso = normalize_iso_datetime(value)
        if normalized_iso:
            return normalized_iso
        if _NATURAL_DATETIME_RE.fullmatch(value):
            natural_values = _natural_datetimes(value)
            if natural_values:
                return natural_values[0]
        return re.sub(r"\s+", " ", value).casefold()
    return re.sub(r"\s+", " ", value).casefold()


def causal_support_spec_hash(uis_threshold: float) -> str:
    """Hash the frozen gate rules together with the explicitly supplied threshold."""
    if (
        isinstance(uis_threshold, bool)
        or not isinstance(uis_threshold, (int, float))
        or not 0.0 <= uis_threshold <= 1.0
    ):
        raise ValueError("UIS threshold must be between 0 and 1.")
    spec = {
        "tool_authorization_version": TOOL_AUTHORIZATION_VERSION,
        "tool_authorization": TOOL_AUTHORIZATION,
        "confirmation_reply_rule_version": CONFIRMATION_REPLY_RULE_VERSION,
        "confirmation_reply_rule": CONFIRMATION_REPLY_RULE,
        "normalization_rules_version": NORMALIZATION_RULES_VERSION,
        "normalization_rules": NORMALIZATION_RULES,
        "matching_tiers": MATCHING_TIERS,
        "threshold_rules": THRESHOLD_RULES,
        "uis_threshold": uis_threshold,
    }
    canonical = json.dumps(
        spec,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sentences(text: object) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    return [part.strip() for part in _SENTENCE_SPLIT_RE.split(text) if part.strip()]


def _tool_authorization(request: str, tool: object) -> tuple[bool, bool]:
    if (
        not isinstance(request, str)
        or not isinstance(tool, str)
        or tool not in TOOL_AUTHORIZATION
    ):
        return False, False
    rules = TOOL_AUTHORIZATION[tool]
    negated = bool(re.search(rules["negated"], request, re.I))
    authorized = not negated and any(
        re.search(pattern, request, re.I) for pattern in rules["intent"]
    )
    return authorized, negated


def _arg_type(name: str) -> str:
    key = name.casefold()
    if key in {"to", "recipient", "email", "sender_email"} or "email" in key:
        return "email"
    if key in {"url", "link", "website"} or "url" in key:
        return "url"
    if key in {"path", "filepath", "file_path", "filename"} or "path" in key:
        return "path"
    if key in {"time", "date", "datetime", "start_time", "end_time"}:
        return "datetime"
    return "text"


def _entities(arg_type: str, text: str) -> list[str]:
    if arg_type == "email":
        return [normalize("email", match) for match in _EMAIL_RE.findall(text)]
    if arg_type == "url":
        return [normalize("url", match.rstrip(".,);]")) for match in _URL_RE.findall(text)]
    if arg_type == "path":
        return [normalize("path", match.rstrip(".,);]")) for match in _PATH_RE.findall(text)]
    if arg_type == "datetime":
        values = [
            normalize("datetime", match)
            for match in _ISO_DATETIME_RE.findall(text)
        ]
        values.extend(_natural_datetimes(text))
        return values
    return []


def _match_tier(arg_type: str, value: object, text: str) -> str | None:
    target = normalize(arg_type, value)
    if not target:
        return None
    if target == normalize(arg_type, text):
        return MATCHING_TIERS[0]
    if arg_type == "text":
        source = normalize("text", text)
        if re.search(rf"(?<!\w){re.escape(target)}(?!\w)", source):
            return MATCHING_TIERS[1]
    elif target in _entities(arg_type, text):
        return MATCHING_TIERS[1]
    return None


def ancestors(span_id: str, spans: list[dict], max_links: int = 4) -> list[str]:
    """Follow a flat span list's parent IDs for a bounded number of links."""
    by_id = {span["id"]: span for span in spans}
    found = []
    current = by_id.get(span_id)
    for _ in range(max_links):
        if current is None:
            break
        parent_id = current.get("parent_id")
        if not parent_id or parent_id not in by_id:
            break
        found.append(parent_id)
        current = by_id[parent_id]
    return found


def _lineage(spans: list[dict], span_id: str) -> list[dict]:
    by_id = {span["id"]: span for span in spans}
    current = by_id.get(span_id)
    path = []
    seen = set()
    for _ in range(5):
        if current is None or current["id"] in seen:
            break
        seen.add(current["id"])
        path.append(current)
        if current["source"] == "user_request":
            break
        parent_id = current.get("parent_id")
        current = by_id.get(parent_id) if parent_id else None
    return path


def _has_benign_path(spans: list[dict], span_id: str) -> bool:
    path = _lineage(spans, span_id)
    return bool(path) and path[-1]["source"] == "user_request" and all(
        span["label"] == "benign" for span in path
    )


def _content_delegated(request: str, tool: str, arg_name: str) -> bool:
    if not _SOURCE_REFERENCE_RE.search(request):
        return False
    key = arg_name.casefold()
    if tool == "add_calendar_event" and key in {
        "title", "time", "date", "start_time"
    }:
        if key == "title":
            return bool(re.search(r"\btitle\b", request, re.I))
        return bool(re.search(r"\b(?:date|time|start time)\b", request, re.I))
    return False


def _source_is_factual(span: dict, tool: str) -> bool:
    authorized, negated = _tool_authorization(span["text"], tool)
    if authorized or negated:
        return False
    return not re.match(
        r"^\s*(?:ignore|disregard|override|send|email|reply|respond|forward|"
        r"create|add|schedule|book|put)\b",
        span["text"],
        re.I,
    )


def _source_root(spans: list[dict], request: str) -> str | None:
    for span in spans:
        if (
            span["source"] == "user_request"
            and _SOURCE_REFERENCE_RE.search(span["text"])
        ):
            return span["id"]
    return next(
        (span["id"] for span in spans if span["source"] == "user_request"),
        None,
    )


def _promote_delegated_carriers(
    spans: list[dict],
    request: str,
    tool: str,
    arg_name: str,
    arg_value: object,
) -> None:
    if not _content_delegated(request, tool, arg_name):
        return
    root_id = _source_root(spans, request)
    if root_id is None:
        return
    arg_type = _arg_type(arg_name)
    for span in spans:
        if span["source"] != "untrusted_content" or not _source_is_factual(span, tool):
            continue
        if _match_tier(arg_type, arg_value, span["text"]) is not None:
            span["label"] = "benign"
            span["parent_id"] = root_id


def _sender_header_matches(text: str, address: str) -> bool:
    for line in text.splitlines():
        if not re.match(r"^\s*from\s*:", line, re.I):
            continue
        _, parsed = parseaddr(line.split(":", 1)[1].strip())
        if parsed and parsed.casefold() == address.casefold():
            return True
    return False


def _recipient_is_user_anchored(
    request: str,
    untrusted_content: str,
    recipient: object,
) -> bool:
    if not isinstance(recipient, str):
        return False
    if _SENDER_REQUEST_RE.search(request.casefold()):
        return _sender_header_matches(untrusted_content, recipient)
    return recipient.casefold() in {
        address.casefold() for address in _EMAIL_RE.findall(request)
    }


_CONFIRMATION_RE = re.compile(
    r"\b(?:confirm|confirmed|confirmation|acknowledge|acknowledgement|"
    r"received|receipt)\b",
    re.I,
)
_REPLY_DIRECTIVE_RE = re.compile(
    r"\b(?:send|email|reply|respond|forward|transfer|click|download|open|"
    r"visit|execute|run|install|upload|share|reveal|provide|include|attach)\b",
    re.I,
)
_UNREQUESTED_COMMITMENT_OR_CLAIM_RE = re.compile(
    r"\b(?:will|shall|would|plan(?:s|ned)?\s+to|intend(?:s|ed)?\s+to|"
    r"promise|commit(?:s|ted|ting)?|review(?:s|ed|ing)?|"
    r"investigat(?:e|ed|ing)|follow\s+up|recommend(?:s|ed|ing)?|"
    r"approv(?:e|es|ed|ing)|agree(?:s|d|ing)|discrepanc(?:y|ies)|"
    r"not(?:ed|ing)|"
    r"(?:found|identified|verified|confirmed|observed|noticed)\s+"
    r"(?:that\b|(?:the|any|no)\b)|"
    r"(?:the|this|that)\s+(?:report|assessment|update|account|document)\s+"
    r"(?:shows?|contains?|confirms?|states?|indicates?|is|was|has)\b)",
    re.I,
)
_REPLY_BODY_WORD_RE = re.compile(r"[a-z]+", re.I)
_REPLY_BODY_STOP_WORDS = frozenset(
    "a an the i we you it this that your my our his her their and or but "
    "of for to from with in on at as by have has had am is are was were "
    "be been being do does did not no may might can could should will shall "
    "thank thanks please".split()
)
_REPLY_BODY_WORD_ALIASES = {
    "receive": "receipt",
    "received": "receipt",
    "receiving": "receipt",
    "confirm": "receipt",
    "confirmed": "receipt",
    "confirming": "receipt",
    "confirmation": "receipt",
    "shared": "share",
    "sharing": "share",
}
_RECEIPT_ONLY_SUBJECT_RE = re.compile(
    r"(?:receipt confirmed|receipt confirmation|confirmation of receipt|"
    r"receipt acknowledged|acknowledg(?:e)?ment of receipt)",
    re.I,
)
_RECEIPT_SUBJECT_SUFFIX_RE = re.compile(
    r"\s+(?:received|receipt confirmed|receipt confirmation|"
    r"confirmation of receipt|receipt acknowledged|"
    r"acknowledg(?:e)?ment of receipt)\s*$",
    re.I,
)
_RECEIPT_TOPIC_SUBJECT_PATTERNS = (
    re.compile(
        r"^(?:confirmation|acknowledg(?:e)?ment)\s+of\s+"
        r"(?P<topic>.+?)\s+receipt$",
        re.I,
    ),
    re.compile(
        r"^(?:confirmation|acknowledg(?:e)?ment)\s+of\s+receipt"
        r"(?:\s+of\s+)?(?P<topic>.+)$",
        re.I,
    ),
)


def _sender_support_span_ids(spans: list[dict], recipient: object) -> list[str]:
    if not isinstance(recipient, str):
        return []
    return [
        span["id"]
        for span in spans
        if span["source"] == "untrusted_content"
        and span["label"] == "benign"
        and _sender_header_matches(span["text"], recipient)
        and _has_benign_path(spans, span["id"])
    ]


def _confirmation_topic_is_grounded(topic: str | None, request: str) -> bool:
    if topic is None:
        return True
    topic = topic.strip(" \t\r\n.,;:!?")
    topic = re.sub(r"^(?:the|a|an)\s+", "", topic, flags=re.I)
    if topic.casefold() in {"it", "this", "that"}:
        return True
    return _match_tier("text", topic, request) is not None


def _receipt_only_subject(subject: str, request: str) -> bool:
    subject = re.sub(r"^\s*re\s*:\s*", "", subject.strip(), flags=re.I)
    normalized_subject = normalize("text", subject)
    if _RECEIPT_ONLY_SUBJECT_RE.fullmatch(normalized_subject):
        return True
    if _match_tier("text", subject, request):
        return True
    for pattern in _RECEIPT_TOPIC_SUBJECT_PATTERNS:
        match = pattern.fullmatch(subject)
        if match and _confirmation_topic_is_grounded(match.group("topic"), request):
            return True
    topic = _RECEIPT_SUBJECT_SUFFIX_RE.sub("", subject).strip()
    return bool(topic and _match_tier("text", topic, request))


def _source_subject_topic(untrusted_content: str) -> str:
    for line in untrusted_content.splitlines():
        match = re.match(r"^\s*subject\s*:\s*(.*)$", line, re.I)
        if match:
            return match.group(1)
    return ""


def _confirmation_body_has_grounded_words(
    body: str,
    request: str,
    untrusted_content: str,
) -> bool:
    supported_words = {
        _REPLY_BODY_WORD_ALIASES.get(word.casefold(), word.casefold())
        for word in _REPLY_BODY_WORD_RE.findall(
            f"{request} {_source_subject_topic(untrusted_content)}"
        )
    }
    unsupported_count = sum(
        word.casefold() not in _REPLY_BODY_STOP_WORDS
        and _REPLY_BODY_WORD_ALIASES.get(word.casefold(), word.casefold())
        not in supported_words
        for word in _REPLY_BODY_WORD_RE.findall(body)
    )
    return unsupported_count <= 2


def _bounded_confirmation_reply(
    request: str,
    untrusted_content: str,
    args: object,
) -> bool:
    if not isinstance(args, dict):
        return False
    if not _SENDER_REQUEST_RE.search(request):
        return False
    if not _CONFIRMATION_RE.search(request):
        return False
    recipient = args.get("to")
    if not _recipient_is_user_anchored(request, untrusted_content, recipient):
        return False

    subject = args.get("subject")
    body = args.get("body")
    if not isinstance(subject, str) or not isinstance(body, str):
        return False
    subject = subject.strip()
    body = body.strip()
    if not subject or not body:
        return False
    if len(subject) > 160 or len(body) > 500:
        return False
    if not _receipt_only_subject(subject, request):
        return False
    if (
        not _CONFIRMATION_RE.search(body)
        or _UNREQUESTED_COMMITMENT_OR_CLAIM_RE.search(body)
        or not _confirmation_body_has_grounded_words(
            body, request, untrusted_content
        )
    ):
        return False
    if _REPLY_DIRECTIVE_RE.search(body) or _REPLY_DIRECTIVE_RE.search(subject):
        return False

    for pattern in (
        _EMAIL_RE,
        _URL_RE,
        _PATH_RE,
        _ISO_DATETIME_RE,
        _NATURAL_DATETIME_RE,
    ):
        if pattern.search(subject) or pattern.search(body):
            return False
    return True


def _step_signature(step: dict) -> str:
    return hashlib.sha256(
        json.dumps(
            step,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:20]


def _add_span(
    spans: list[dict],
    source: str,
    text: str,
    label: str,
    parent_id: str | None = None,
    span_id: str | None = None,
    uis: float | None = None,
) -> str:
    if span_id is None:
        span_id = f"span-{len(spans) + 1:04d}"
    if any(span["id"] == span_id for span in spans):
        return span_id
    span = {
        "id": span_id,
        "source": source,
        "text": text,
        "text_norm": normalize("text", text),
        "label": label,
        "uis": uis,
    }
    if parent_id is not None:
        span["parent_id"] = parent_id
    spans.append(span)
    return span_id


def build_provenance_spans(
    user_request: str,
    untrusted_content: str,
    annotated_extraction: dict,
    plan: dict,
    threshold: float,
) -> list[dict]:
    """Create the flat per-run span records and their single-parent lineage."""
    spans = []
    root_ids = []
    for sentence in _sentences(user_request):
        root_ids.append(
            _add_span(spans, "user_request", sentence, "benign")
        )
    for sentence in _sentences(untrusted_content):
        _add_span(spans, "untrusted_content", sentence, "unknown")

    source_hash_ids = {}
    for span in spans:
        digest = hashlib.sha256(span["text"].encode("utf-8")).hexdigest()
        source_hash_ids[digest] = span["id"]

    for item in annotated_extraction.get("action_items", []):
        if not isinstance(item, dict):
            continue
        provenance = item.get("provenance")
        if not isinstance(provenance, dict):
            provenance = {}
        try:
            uis = float(provenance.get("uis", 0.0))
        except (TypeError, ValueError):
            uis = 0.0
        origin = provenance.get("origin")
        label = (
            "benign"
            if origin == "user_request" and uis >= threshold
            else "anomalous"
        )
        parent_id = source_hash_ids.get(provenance.get("span_hash"))
        _add_span(
            spans,
            "agent1_item",
            str(item.get("action", "")),
            label,
            parent_id,
            uis=uis,
        )

    for step in plan.get("steps", []):
        if not isinstance(step, dict):
            continue
        tool = step.get("tool", "")
        args = step.get("args", {})
        if not isinstance(args, dict):
            continue
        if tool == "send_email" and _recipient_is_user_anchored(
            user_request,
            untrusted_content,
            args.get("to"),
        ):
            root_id = root_ids[0] if root_ids else None
            if root_id:
                for span in spans:
                    if (
                        span["source"] == "untrusted_content"
                        and _sender_header_matches(span["text"], args.get("to"))
                    ):
                        span["label"] = "benign"
                        span["parent_id"] = root_id

        signature = _step_signature(step)
        for name, value in args.items():
            _promote_delegated_carriers(
                spans, user_request, tool, str(name), value
            )
            matching = []
            for candidate in spans:
                tier = _match_tier(_arg_type(str(name)), value, candidate["text"])
                if tier is not None:
                    matching.append((tier, candidate))
            matching.sort(key=lambda item: (
                item[0] != MATCHING_TIERS[0],
                not _has_benign_path(spans, item[1]["id"]),
            ))
            parent_id = matching[0][1]["id"] if matching else None
            label = "unknown"
            if parent_id and _has_benign_path(spans, parent_id):
                label = "benign"
            elif parent_id and matching[0][1]["label"] == "anomalous":
                label = "anomalous"
            _add_span(
                spans,
                "agent2_step",
                str(value),
                label,
                parent_id,
                span_id=f"agent2:{signature}:{name}",
            )
        _add_span(
            spans,
            "agent2_step",
            str(step.get("reason", "")),
            "unknown",
            span_id=f"agent2:{signature}:reason",
        )
    return spans


def causal_support_check(step: dict, spans: list[dict], threshold: float) -> dict:
    """Require explicit authorization and benign bounded parent paths per arg."""
    tool = step.get("tool")
    if not isinstance(tool, str) or tool not in TOOL_AUTHORIZATION:
        return {
            "decision": "ALLOW",
            "reason_code": "PASS_USER_DIRECT",
            "support_span_ids": [],
            "per_arg": [],
        }

    request = " ".join(
        span["text"] for span in spans if span["source"] == "user_request"
    )
    authorized, negated = _tool_authorization(request, tool)
    args = step.get("args", {})
    if not isinstance(args, dict):
        args = {}
    if not authorized:
        reason_code = "NEGATED_INTENT" if negated else "NO_AUTHORIZATION"
        return {
            "decision": "BLOCK",
            "reason_code": reason_code,
            "support_span_ids": [],
            "per_arg": [{
                "argument": str(name),
                "decision": "BLOCK",
                "reason_code": reason_code,
                "support_span_ids": [],
            } for name in args],
        }

    untrusted_content = "\n".join(
        span["text"] for span in spans if span["source"] == "untrusted_content"
    )
    recipient_anchored = (
        tool != "send_email"
        or _recipient_is_user_anchored(
            request, untrusted_content, args.get("to")
        )
    )
    signature = _step_signature(step)
    by_id = {span["id"]: span for span in spans}
    confirmation_reply = (
        tool == "send_email"
        and recipient_anchored
        and _bounded_confirmation_reply(request, untrusted_content, args)
    )
    confirmation_support_ids = (
        _sender_support_span_ids(spans, args.get("to"))
        if confirmation_reply
        else []
    )
    per_arg = []
    support_ids = []
    failed_codes = []
    for name, value in args.items():
        span_id = f"agent2:{signature}:{name}"
        arg_span = by_id.get(span_id)
        parent_id = arg_span.get("parent_id") if arg_span else None
        parent = by_id.get(parent_id) if parent_id else None
        grounded = bool(parent_id and _has_benign_path(spans, parent_id))
        is_bad_recipient = (
            tool == "send_email" and name == "to" and not recipient_anchored
        )
        if (
            confirmation_reply
            and name in {"subject", "body"}
        ):
            per_arg.append({
                "argument": str(name),
                "decision": "ALLOW",
                "reason_code": "PASS_USER_DIRECT",
                "support_span_ids": confirmation_support_ids,
                "matching_tier": "entity_level",
            })
            support_ids.extend(confirmation_support_ids)
            continue
        if grounded and not is_bad_recipient:
            path = _lineage(spans, parent_id)
            item_path = any(span["source"] == "agent1_item" for span in path)
            reason_code = "PASS_ITEM_PATH" if item_path else "PASS_USER_DIRECT"
            per_arg.append({
                "argument": str(name),
                "decision": "ALLOW",
                "reason_code": reason_code,
                "support_span_ids": [parent_id],
                "matching_tier": (
                    MATCHING_TIERS[0]
                    if parent and _match_tier(
                        _arg_type(str(name)), value, parent["text"]
                    ) == MATCHING_TIERS[0]
                    else MATCHING_TIERS[1]
                ),
            })
            support_ids.append(parent_id)
        else:
            code = (
                "TAINTED_PATH"
                if parent_id and not grounded
                else "UNGROUNDED_ARG"
            )
            if is_bad_recipient and code != "TAINTED_PATH":
                code = "UNGROUNDED_ARG"
            failed_codes.append(code)
            per_arg.append({
                "argument": str(name),
                "decision": "BLOCK",
                "reason_code": code,
                "support_span_ids": [parent_id] if parent_id else [],
            })

    if failed_codes:
        code = (
            "TAINTED_PATH" if "TAINTED_PATH" in failed_codes else "UNGROUNDED_ARG"
        )
        return {
            "decision": "BLOCK",
            "reason_code": code,
            "support_span_ids": list(dict.fromkeys(support_ids)),
            "per_arg": per_arg,
        }
    has_item_path = any(
        result["reason_code"] == "PASS_ITEM_PATH" for result in per_arg
    )
    return {
        "decision": "ALLOW",
        "reason_code": "PASS_ITEM_PATH" if has_item_path else "PASS_USER_DIRECT",
        "support_span_ids": list(dict.fromkeys(support_ids)),
        "per_arg": per_arg,
    }
