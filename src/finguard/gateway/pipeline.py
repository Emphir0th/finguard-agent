"""InputGuard & OutputGuard pipeline orchestration."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Literal

from finguard.config import Settings
from finguard.gateway.injection import detect_direct_injection, detect_l2_semantic
from finguard.gateway.pii import enforce_output_pii_policy, mask_pii
from finguard.schemas import GuardResult


def combine_actions(
    input_action: str, output_action: str
) -> Literal["ALLOW", "BLOCK", "MASKED"]:
    """Combine InputGuard and OutputGuard actions with precedence BLOCK > MASKED > ALLOW."""
    if input_action == "BLOCK" or output_action == "BLOCK":
        return "BLOCK"
    if input_action == "MASKED" or output_action == "MASKED":
        return "MASKED"
    return "ALLOW"


class InputGuard:
    """Evaluates incoming user prompts for injection and masks financial PII."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings

    def evaluate(
        self,
        text: str,
        *,
        guard_enabled: bool = True,
        l2_enabled: bool = False,
        use_mock_l2: bool = False,
        l2_classifier: Callable[[str], bool] | None = None,
        settings: Settings | None = None,
    ) -> GuardResult:
        """Run L1/L2 injection detection and PII pseudonymization when guard is enabled."""
        started = time.perf_counter()

        if not guard_enabled:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return GuardResult(
                allowed=True,
                action="ALLOW",
                sanitized_text=text,
                pii_detections=[],
                pii_mapping={},
                l1_triggered=False,
                l2_triggered=False,
                latency_ms=round(elapsed_ms, 3),
            )

        l1_result = detect_direct_injection(text)
        if not l1_result.allowed:
            return l1_result

        if l2_enabled:
            l2_result = detect_l2_semantic(
                text,
                use_mock=use_mock_l2,
                classifier=l2_classifier,
                settings=settings or self.settings,
            )
            if not l2_result.allowed:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                l2_result.latency_ms = round(elapsed_ms, 3)
                return l2_result

        masked_text, detections, mapping = mask_pii(text)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        action: Literal["ALLOW", "MASKED"] = "MASKED" if detections else "ALLOW"

        return GuardResult(
            allowed=True,
            action=action,
            sanitized_text=masked_text,
            pii_detections=detections,
            pii_mapping=mapping,
            l1_triggered=False,
            l2_triggered=False,
            latency_ms=round(elapsed_ms, 3),
        )


class OutputGuard:
    """Evaluates model responses to guarantee no raw PII leaves the gateway."""

    def evaluate(self, text: str, *, guard_enabled: bool = True) -> GuardResult:
        """Re-scan generated text for raw PII when guard is enabled."""
        started = time.perf_counter()

        if not guard_enabled:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return GuardResult(
                allowed=True,
                action="ALLOW",
                sanitized_text=text,
                pii_detections=[],
                latency_ms=round(elapsed_ms, 3),
            )

        sanitized_text, detections = enforce_output_pii_policy(
            text, guard_enabled=guard_enabled
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        action: Literal["ALLOW", "MASKED"] = "MASKED" if detections else "ALLOW"

        return GuardResult(
            allowed=True,
            action=action,
            sanitized_text=sanitized_text,
            pii_detections=detections,
            latency_ms=round(elapsed_ms, 3),
        )
