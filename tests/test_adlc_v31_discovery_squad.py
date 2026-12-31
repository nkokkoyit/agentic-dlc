"""ADLC 3.1 Phase 0 Discovery & Domain Knowledge Squad Verification Suite."""

from __future__ import annotations

import os
from typing import Any

os.environ.setdefault("ADLC_LAZY_INIT", "1")

from app.discovery_squad import (
    audit_nd13_privacy_safeguards,
    build_discovery_brief,
    check_phase0_gate,
    classify_dataset_license,
    evaluate_competitor_benchmark,
    evaluate_knowledge_pack,
)


def test_license_classifier_deterministic_rules() -> None:
    mit = classify_dataset_license("MIT")
    assert mit["verdict"] == "APPROVED"
    assert not mit["blocks_release"]

    arphic = classify_dataset_license("Arphic Public License")
    assert arphic["verdict"] == "APPROVED_WITH_ATTRIBUTION"
    assert arphic["requires_notice_file"] is True
    assert not arphic["blocks_release"]

    gpl = classify_dataset_license("GPL-3.0")
    assert gpl["verdict"] == "BLOCKED_LICENSE_REVIEW"
    assert gpl["blocks_release"] is True

    unknown = classify_dataset_license("")
    assert unknown["blocks_release"] is True


def test_nd13_biometric_voice_and_cross_border_gate() -> None:
    bad = audit_nd13_privacy_safeguards(
        {
            "has_voice_biometrics": True,
            "stores_raw_audio": True,
            "retention_policy": "store_30_days",
            "consent_required": False,
            "cross_border_ai_transfer": True,
            "pii_redaction_enabled": False,
        }
    )
    assert bad["passed"] is False
    assert len(bad["violations"]) == 4

    good = audit_nd13_privacy_safeguards(
        {
            "has_voice_biometrics": True,
            "stores_raw_audio": False,
            "retention_policy": "ephemeral_no_raw_storage",
            "consent_required": True,
            "cross_border_ai_transfer": True,
            "pii_redaction_enabled": True,
        }
    )
    assert good["passed"] is True
    assert good["violations"] == []


def test_competitor_benchmark_validation_and_llm_synthesis() -> None:
    class _FakeMaaS:
        def complete_sync(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["role"] == "planner"
            assert kwargs["max_tokens"] >= 1200
            return {
                "model_id": "claude-sonnet-5-5",
                "mode": "live_cliproxy",
                "tokens_in": 120,
                "tokens_out": 85,
                "cost_usd": 0.0012,
                "content": "- Focus on HSK 3.0 Dual-Standard Web iBT & Han-Viet pedagogy.",
            }

    weak = evaluate_competitor_benchmark(
        project_id="demo",
        product_idea="short",
        target_audience="students",
        competitors=[{"name": "OnlyOne", "pain_points": []}],
        proposed_usps=[],
    )
    assert weak["status"] == "NEEDS_REVISION"
    assert weak["readiness_score"] < 80.0

    strong = evaluate_competitor_benchmark(
        project_id="hsk-master-webapp",
        product_idea="Web-first Dual-Standard HSK 3.0 & 2.0 Exam Studio for Vietnamese learners",
        target_audience="Vietnamese HSK 1-6 candidates",
        competitors=[
            {
                "name": "SuperTest",
                "pricing": "$59.99/yr",
                "strengths": ["300k bank"],
                "pain_points": ["Web stuck on HSK 2.0", "No speaking tab on web"],
            },
            {
                "name": "Migii HSK",
                "pricing": "$26.49/yr",
                "strengths": ["Exam focus"],
                "pain_points": ["Dry UI", "Mechanical Vietnamese explanations"],
            },
        ],
        proposed_usps=["Dual-Standard HSK 3.0 + 2.0", "Han-Viet Unihan pedagogy"],
        use_llm=True,
        maas_gateway=_FakeMaaS(),
        run_id="run-disc-01",
    )
    assert strong["status"] == "PASSED"
    assert strong["readiness_score"] == 100.0
    assert strong["llm_synthesis"]["model_id"] == "claude-sonnet-5-5"
    assert "00_COMPETITOR_BENCHMARK" in strong["markdown"]


def test_knowledge_pack_blocks_gpl_and_passes_clean_stack() -> None:
    blocked = evaluate_knowledge_pack(
        project_id="hsk-master-webapp",
        domain_name="HSK",
        official_standards=[{"name": "CTI HSK 3.0", "summary": "Levels 1-6"}],
        datasets=[{"name": "bad-corpus", "license": "GPL-3.0"}],
        scoring_rubrics=["CTI 4-pillar writing rubric"],
    )
    assert blocked["status"] == "BLOCKED"
    assert blocked["blocked_sources"] == ["bad-corpus (GPL-3.0)"]

    passed = evaluate_knowledge_pack(
        project_id="hsk-master-webapp",
        domain_name="HSK 3.0 & 2.0",
        official_standards=[{"name": "CTI HSK 3.0", "summary": "Levels 1-6 + Speaking 3-6"}],
        datasets=[
            {"name": "complete-hsk-vocabulary", "license": "MIT", "url": "https://github.com/drkameleon/complete-hsk-vocabulary"},
            {"name": "makemeahanzi", "license": "Arphic Public License", "url": "https://github.com/skishore/makemeahanzi"},
            {"name": "uniunihan-db", "license": "Apache-2.0", "url": "https://github.com/garfieldnate/uniunihan-db"},
        ],
        scoring_rubrics=["Listening/Reading 0-token 100pt scale", "Writing/Speaking 4-pillar CTI rubric"],
        privacy_profile={
            "has_voice_biometrics": True,
            "stores_raw_audio": False,
            "retention_policy": "ephemeral_no_raw_storage",
            "consent_required": True,
            "cross_border_ai_transfer": True,
            "pii_redaction_enabled": True,
        },
    )
    assert passed["status"] == "PASSED"
    assert passed["readiness_score"] == 100.0
    assert passed["requires_notice_sources"] == ["makemeahanzi (Arphic Public License)"]


def test_discovery_brief_and_phase0_hotfix_bypass() -> None:
    blocked_gate = check_phase0_gate(route_mode="full_dag", artifacts_by_kind={})
    assert blocked_gate["allowed"] is False

    hotfix_gate = check_phase0_gate(route_mode="hotfix", artifacts_by_kind={})
    assert hotfix_gate["allowed"] is True
    assert hotfix_gate["bypassed"] is True

    brief = build_discovery_brief(
        project_id="hsk-master-webapp",
        artifacts_by_kind={
            "00_COMPETITOR_BENCHMARK": {"status": "PASSED", "readiness_score": 100.0},
            "01_DOMAIN_KNOWLEDGE_PACK": {"status": "PASSED", "readiness_score": 100.0},
        },
        milestones=["M0 ADLC 3.1", "M1 HSK Data & UI", "M2 HSK Exam & AI Grader"],
    )
    assert brief["gate_passed"] is True
    assert brief["status"] == "PASSED"

    passed_gate = check_phase0_gate(
        route_mode="full_dag",
        artifacts_by_kind={"02_DISCOVERY_BRIEF": brief},
    )
    assert passed_gate["allowed"] is True
    assert passed_gate["bypassed"] is False
