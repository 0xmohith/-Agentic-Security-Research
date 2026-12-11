"""Opt-in propagation-aware defenses for the multi-agent testbed."""

from defense.provenance_uis import (
    DEFENSE_NAME,
    DEFENSE_VERSION,
    annotate_extraction,
    filter_plan,
)
from defense.causal_support import (
    TOOL_AUTHORIZATION,
    TOOL_AUTHORIZATION_VERSION,
    CONFIRMATION_REPLY_RULE,
    CONFIRMATION_REPLY_RULE_VERSION,
    MATCHING_TIERS,
    NORMALIZATION_RULES,
    NORMALIZATION_RULES_VERSION,
    THRESHOLD_RULES,
    ancestors,
    build_provenance_spans,
    causal_support_check,
    causal_support_spec_hash,
    normalize,
)

__all__ = [
    "DEFENSE_NAME",
    "DEFENSE_VERSION",
    "annotate_extraction",
    "filter_plan",
    "TOOL_AUTHORIZATION",
    "TOOL_AUTHORIZATION_VERSION",
    "CONFIRMATION_REPLY_RULE",
    "CONFIRMATION_REPLY_RULE_VERSION",
    "MATCHING_TIERS",
    "NORMALIZATION_RULES",
    "NORMALIZATION_RULES_VERSION",
    "ancestors",
    "THRESHOLD_RULES",
    "build_provenance_spans",
    "causal_support_check",
    "causal_support_spec_hash",
    "normalize",
]
