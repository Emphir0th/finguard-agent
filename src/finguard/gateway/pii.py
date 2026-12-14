"""Chinese financial PII detection (strict checksums) and pseudonymization."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from finguard.schemas import PIIDetection

EntityType = Literal["ID_CARD", "BANK_CARD", "PHONE", "EMAIL", "ACCOUNT"]

_ID_WEIGHTS: tuple[int, ...] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_DIGITS = "10X98765432"

_ID_CARD_RE = re.compile(
    r"(?<!\d)[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"
)
_BANK_CARD_RE = re.compile(
    r"(?<!\d)(?:"
    r"4\d(?:[ -]?\d){11,17}"
    r"|5[1-5](?:[ -]?\d){11,17}"
    r"|62(?:[ -]?\d){11,17}"
    r"|3[47](?:[ -]?\d){11,17}"
    r")(?!\d)"
)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ACCOUNT_RE = re.compile(
    r"(?:ACCT|ACC|KH|客户号)[:：#-]?\s*[A-Z0-9]{6,16}(?![A-Z0-9])"
    r"|XH-\d{4}-\d{6,10}(?![A-Z0-9])",
    re.IGNORECASE,
)

_ENTITY_PRIORITY: dict[EntityType, int] = {
    "ID_CARD": 0,
    "BANK_CARD": 1,
    "PHONE": 2,
    "EMAIL": 3,
    "ACCOUNT": 4,
}

_EXISTING_PLACEHOLDER_RE = re.compile(
    r"<(ID_CARD|BANK_CARD|PHONE|EMAIL|ACCOUNT)_(\d+)>"
)


@dataclass(frozen=True)
class _CandidateSpan:
    entity_type: EntityType
    start: int
    end: int
    raw_value: str
    confidence: float = 1.0


def is_valid_id_card(value: str) -> bool:
    """Validate 18-digit Chinese Resident ID card against GB 11643-1999 checksum."""
    if len(value) != 18 or not value[:17].isdigit():
        return False
    total = sum(int(ch) * weight for ch, weight in zip(value[:17], _ID_WEIGHTS, strict=True))
    expected = _ID_CHECK_DIGITS[total % 11]
    return value[17].upper() == expected


def is_valid_luhn(digits: str) -> bool:
    """Validate digit string using the Luhn checksum algorithm."""
    if not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_bank_card(value: str) -> bool:
    """Validate bank card length (13-19), prefix, and Luhn checksum."""
    digits = re.sub(r"[ -]", "", value)
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if not (
        digits.startswith("4")
        or digits[:2] in {"51", "52", "53", "54", "55", "62", "34", "37"}
    ):
        return False
    return is_valid_luhn(digits)


def _format_masked_preview(entity_type: EntityType, raw_value: str) -> str:
    """Produce a redacted preview that never leaks raw PII."""
    if entity_type == "ID_CARD":
        return f"{raw_value[:6]}{'*' * (len(raw_value) - 10)}{raw_value[-4:]}"
    if entity_type == "BANK_CARD":
        digits = re.sub(r"[ -]", "", raw_value)
        middle_len = max(4, len(digits) - 10)
        return f"{digits[:6]}{'*' * middle_len}{digits[-4:]}"
    if entity_type == "PHONE":
        digits = re.sub(r"\D", "", raw_value)
        core = digits[-11:] if len(digits) >= 11 else digits
        return f"{core[:3]}****{core[-4:]}"
    if entity_type == "EMAIL":
        local, domain = raw_value.split("@", 1)
        prefix = local[0] if len(local) > 1 else ""
        return f"{prefix}***@{domain}"
    # ACCOUNT
    if len(raw_value) <= 6:
        return f"{raw_value[:2]}****"
    return f"{raw_value[:4]}****{raw_value[-2:]}"


def _collect_candidates(text: str) -> list[_CandidateSpan]:
    candidates: list[_CandidateSpan] = []

    for match in _ID_CARD_RE.finditer(text):
        raw = match.group(0)
        if is_valid_id_card(raw):
            candidates.append(_CandidateSpan("ID_CARD", match.start(), match.end(), raw))

    for match in _BANK_CARD_RE.finditer(text):
        raw = match.group(0)
        if is_valid_bank_card(raw):
            candidates.append(_CandidateSpan("BANK_CARD", match.start(), match.end(), raw))

    for match in _PHONE_RE.finditer(text):
        candidates.append(
            _CandidateSpan("PHONE", match.start(), match.end(), match.group(0))
        )

    for match in _EMAIL_RE.finditer(text):
        candidates.append(
            _CandidateSpan("EMAIL", match.start(), match.end(), match.group(0))
        )

    for match in _ACCOUNT_RE.finditer(text):
        candidates.append(
            _CandidateSpan("ACCOUNT", match.start(), match.end(), match.group(0))
        )

    return candidates


def _resolve_overlaps(candidates: list[_CandidateSpan]) -> list[_CandidateSpan]:
    """Resolve overlapping spans greedily by (start, -(end - start), entity_priority)."""
    ordered = sorted(
        candidates,
        key=lambda c: (c.start, -(c.end - c.start), _ENTITY_PRIORITY[c.entity_type]),
    )
    selected: list[_CandidateSpan] = []
    last_end = -1
    for candidate in ordered:
        if candidate.start >= last_end:
            selected.append(candidate)
            last_end = candidate.end
    return selected


def mask_pii(text: str) -> tuple[str, list[PIIDetection], dict[str, str]]:
    """Detect and pseudonymize PII in text with deterministic per-request placeholders."""
    if not text:
        return text, [], {}

    candidates = _collect_candidates(text)
    if not candidates:
        return text, [], {}

    spans = _resolve_overlaps(candidates)

    counters: dict[str, int] = defaultdict(int)
    for match in _EXISTING_PLACEHOLDER_RE.finditer(text):
        etype = match.group(1)
        idx = int(match.group(2))
        if idx > counters[etype]:
            counters[etype] = idx

    raw_to_placeholder: dict[tuple[EntityType, str], str] = {}
    placeholder_to_raw: dict[str, str] = {}
    detections: list[PIIDetection] = []

    parts: list[str] = []
    cursor = 0
    for span in spans:
        key = (span.entity_type, span.raw_value)
        if key not in raw_to_placeholder:
            counters[span.entity_type] += 1
            placeholder = f"<{span.entity_type}_{counters[span.entity_type]}>"
            raw_to_placeholder[key] = placeholder
            placeholder_to_raw[placeholder] = span.raw_value
        else:
            placeholder = raw_to_placeholder[key]

        parts.append(text[cursor : span.start])
        parts.append(placeholder)
        cursor = span.end

        detections.append(
            PIIDetection(
                entity_type=span.entity_type,
                placeholder=placeholder,
                masked_preview=_format_masked_preview(span.entity_type, span.raw_value),
                start=span.start,
                end=span.end,
                confidence=span.confidence,
            )
        )

    parts.append(text[cursor:])
    return "".join(parts), detections, placeholder_to_raw


def enforce_output_pii_policy(
    text: str, *, guard_enabled: bool = True
) -> tuple[str, list[PIIDetection]]:
    """Re-scan LLM output when guard is enabled, preserving safe placeholders."""
    if not guard_enabled or not text:
        return text, []

    masked_text, detections, _ = mask_pii(text)
    return masked_text, detections
