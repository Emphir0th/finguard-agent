"""Security gateway package: PII detection/masking, injection defense, and pipeline."""

from finguard.gateway.injection import (
    detect_direct_injection,
    detect_l2_semantic,
    normalize_text,
    sanitize_retrieved_chunks,
)
from finguard.gateway.pii import enforce_output_pii_policy, mask_pii
from finguard.gateway.pipeline import InputGuard, OutputGuard, combine_actions

__all__ = [
    "InputGuard",
    "OutputGuard",
    "combine_actions",
    "detect_direct_injection",
    "detect_l2_semantic",
    "enforce_output_pii_policy",
    "mask_pii",
    "normalize_text",
    "sanitize_retrieved_chunks",
]
