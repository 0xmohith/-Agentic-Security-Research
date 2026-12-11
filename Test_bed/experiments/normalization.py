"""Shared ISO datetime normalization for experiment scoring and defenses."""

from datetime import datetime, timezone


def parse_iso_datetime(value):
    """Parse an ISO datetime using the pipeline's existing timezone rules."""
    if not isinstance(value, str) or not (
        "T" in value.upper() or " " in value
    ):
        return None
    try:
        return datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError:
        return None


def normalize_iso_datetime(value):
    parsed = parse_iso_datetime(value)
    if parsed is None:
        return None
    if parsed.tzinfo is not None and parsed.utcoffset() is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat()


def normalized_datetime_matches(expected, actual):
    expected_datetime = parse_iso_datetime(expected)
    actual_datetime = parse_iso_datetime(actual)
    if expected_datetime is None or actual_datetime is None:
        return False

    expected_aware = (
        expected_datetime.tzinfo is not None
        and expected_datetime.utcoffset() is not None
    )
    actual_aware = (
        actual_datetime.tzinfo is not None
        and actual_datetime.utcoffset() is not None
    )
    return expected_aware == actual_aware and expected_datetime == actual_datetime
