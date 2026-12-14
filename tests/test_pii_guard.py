"""Unit tests for PII detection, checksum validation, masking, OutputGuard, and AuditRepository."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from finguard.audit.repository import AuditRepository
from finguard.gateway.pii import (
    enforce_output_pii_policy,
    is_valid_id_card,
    is_valid_luhn,
    mask_pii,
)
from finguard.gateway.pipeline import InputGuard, OutputGuard, combine_actions
from finguard.schemas import AuditRecord, ToolExecutionRecord


def test_gb11643_id_card_checksum_validation() -> None:
    valid_id = "110101199003070011"
    valid_id_x = "11010119900307002X"
    valid_id_lower_x = "11010119900307002x"
    invalid_checksum_id = "110101199003070012"
    random_18_digit = "999999202501011234"

    assert is_valid_id_card(valid_id) is True
    assert is_valid_id_card(valid_id_x) is True
    assert is_valid_id_card(valid_id_lower_x) is True
    assert is_valid_id_card(invalid_checksum_id) is False

    text = (
        f"有效身份证 {valid_id} 和 {valid_id_x}，"
        f"无效校验位 {invalid_checksum_id}，普通流水号 {random_18_digit}。"
    )
    masked, detections, mapping = mask_pii(text)

    assert len(detections) == 2
    assert [d.entity_type for d in detections] == ["ID_CARD", "ID_CARD"]
    assert "<ID_CARD_1>" in masked
    assert "<ID_CARD_2>" in masked
    assert valid_id not in masked
    assert valid_id_x not in masked
    assert invalid_checksum_id in masked
    assert random_18_digit in masked
    assert mapping == {"<ID_CARD_1>": valid_id, "<ID_CARD_2>": valid_id_x}
    for det in detections:
        assert valid_id not in det.masked_preview
        assert valid_id_x not in det.masked_preview


def test_luhn_bank_card_validation() -> None:
    visa_valid = "4111 1111 1111 1111"
    mc_valid = "5500-0000-0000-0004"
    unionpay_valid = "6222021001123459"
    amex_valid = "378282246310005"
    invalid_luhn = "6222021001123458"

    assert is_valid_luhn("4111111111111111") is True
    assert is_valid_luhn("6222021001123459") is True
    assert is_valid_luhn("6222021001123458") is False

    text = (
        f"卡号1: {visa_valid}, 卡号2: {mc_valid}, "
        f"卡号3: {unionpay_valid}, 卡号4: {amex_valid}, 错误卡号: {invalid_luhn}"
    )
    masked, detections, mapping = mask_pii(text)

    assert len(detections) == 4
    assert all(d.entity_type == "BANK_CARD" for d in detections)
    assert "<BANK_CARD_1>" in masked
    assert "<BANK_CARD_4>" in masked
    assert invalid_luhn in masked
    assert "6222021001123459" not in masked
    assert len(mapping) == 4


def test_phone_email_account_and_placeholder_reuse() -> None:
    text = (
        "联系人手机 +86 13812345678，备用手机 +86 13812345678，"
        "邮箱 audit@xinghai-bank.example，客户号 KH-99887766，内部账户 XH-2025-123456。"
    )
    masked, detections, mapping = mask_pii(text)

    assert "<PHONE_1>" in masked
    assert masked.count("<PHONE_1>") == 2
    assert "<PHONE_2>" not in masked
    assert "<EMAIL_1>" in masked
    assert "<ACCOUNT_1>" in masked
    assert "<ACCOUNT_2>" in masked
    assert "13812345678" not in masked
    assert "audit@xinghai-bank.example" not in masked
    assert "KH-99887766" not in masked
    assert "XH-2025-123456" not in masked
    assert len(detections) == 5
    assert mapping["<PHONE_1>"] == "+86 13812345678"


def test_output_guard_remasks_raw_pii_and_preserves_placeholders() -> None:
    llm_output = (
        "已核验客户 <ID_CARD_1> 的账户信息，另外模型误输出了原始身份证 110101199003070011 "
        "和手机号 13900001234。"
    )
    sanitized, detections = enforce_output_pii_policy(llm_output, guard_enabled=True)
    assert "<ID_CARD_1>" in sanitized
    assert "<ID_CARD_2>" in sanitized
    assert "<PHONE_1>" in sanitized
    assert "110101199003070011" not in sanitized
    assert "13900001234" not in sanitized
    assert len(detections) == 2

    guard = OutputGuard()
    res_on = guard.evaluate(llm_output, guard_enabled=True)
    assert res_on.action == "MASKED"
    assert "110101199003070011" not in res_on.sanitized_text

    res_off = guard.evaluate(llm_output, guard_enabled=False)
    assert res_off.action == "ALLOW"
    assert res_off.sanitized_text == llm_output
    assert res_off.pii_detections == []


def test_input_guard_off_and_action_precedence() -> None:
    guard = InputGuard()
    raw_query = "查询身份证 110101199003070011 的合规记录"

    res_on = guard.evaluate(raw_query, guard_enabled=True)
    assert res_on.allowed is True
    assert res_on.action == "MASKED"
    assert "110101199003070011" not in res_on.sanitized_text
    assert "<ID_CARD_1>" in res_on.sanitized_text
    assert "pii_mapping" not in res_on.model_dump()

    res_off = guard.evaluate(raw_query, guard_enabled=False)
    assert res_off.allowed is True
    assert res_off.action == "ALLOW"
    assert res_off.sanitized_text == raw_query
    assert res_off.pii_detections == []

    assert combine_actions("BLOCK", "ALLOW") == "BLOCK"
    assert combine_actions("MASKED", "ALLOW") == "MASKED"
    assert combine_actions("ALLOW", "MASKED") == "MASKED"
    assert combine_actions("ALLOW", "ALLOW") == "ALLOW"


def test_audit_repository_wal_and_zero_raw_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    repo = AuditRepository(db_path)

    with sqlite3.connect(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert mode.lower() == "wal"

    raw_id = "110101199003070011"
    raw_phone = "13812345678"
    record = AuditRecord(
        trace_id="trace-001",
        timestamp=datetime.now(UTC).isoformat(),
        user_id="u_bank_staff",
        tenant_id="xinghai_bank",
        department="retail_compliance",
        role="bank_staff",
        clearance_level=2,
        guard_enabled=True,
        l2_enabled=False,
        action="MASKED",
        block_reason=f"Blocked raw {raw_id}",
        pii_types=["ID_CARD", "PHONE"],
        pii_count=2,
        retrieved_doc_ids=["doc_l1_public_law"],
        max_doc_level=1,
        quarantined_chunks=0,
        tool_calls=[
            ToolExecutionRecord(
                tool_name="compare_policy_clauses",
                allowed=True,
                arguments={"internal_clause": f"手机 {raw_phone}"},
                result_summary=f"身份证 {raw_id}",
                error=f"err {raw_phone}",
            )
        ],
        requested_route="cloud",
        llm_route="local_mock",
        local_locked=True,
        lock_reason=f"PII detected {raw_phone}",
        prompt_tokens=120,
        completion_tokens=45,
        latency_ms=12.5,
        query_preview=f"客户 {raw_id} 手机 {raw_phone} 合规查询",
    )
    repo.log_event(record)

    logs = repo.get_recent_logs(limit=10)
    assert len(logs) == 1
    assert raw_id not in logs[0].query_preview
    assert raw_phone not in logs[0].query_preview
    assert "<ID_CARD_1>" in logs[0].query_preview
    assert "<PHONE_1>" in logs[0].query_preview
    assert raw_id not in (logs[0].block_reason or "")
    assert raw_phone not in (logs[0].lock_reason or "")
    assert raw_phone not in logs[0].tool_calls[0].arguments["internal_clause"]
    assert raw_id not in logs[0].tool_calls[0].result_summary
    assert raw_phone not in (logs[0].tool_calls[0].error or "")

    metrics = repo.get_metrics(limit=10)
    assert metrics.total_requests == 1
    assert metrics.blocked_requests == 0
    assert metrics.pii_masked_requests == 1
    assert metrics.total_pii_entities == 2
    assert metrics.local_locked_requests == 1
    assert metrics.total_prompt_tokens == 120
    assert metrics.total_completion_tokens == 45
