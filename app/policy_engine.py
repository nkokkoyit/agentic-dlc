import re
from pathlib import Path
from typing import Any, ClassVar

import yaml
from pydantic import BaseModel, Field


class RedactionResult(BaseModel):
    redacted_text: str
    detected_types: list[str] = Field(default_factory=list)
    redaction_count: int = 0


class PolicyCheckResult(BaseModel):
    allowed: bool
    assigned_tier: str  # tier_1 | tier_2 | tier_3
    policy_version: str
    veto_reasons: list[str] = Field(default_factory=list)
    requires_human_approval: bool = False


class PIIRedactor:
    """Deterministic 0-token PII & Secret redactor (Nghị định 13/2023/NĐ-CP & Cloud/API credentials)."""

    PATTERNS: ClassVar[list[tuple[str, re.Pattern[str], str]]] = [
        (
            "private_key_pem",
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                re.MULTILINE,
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (
            "db_connection_uri",
            re.compile(r"\b(?:postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?)://[^\s\"'<>]+"),
            "[REDACTED_DB_URI]",
        ),
        ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b"), "[REDACTED_OPENROUTER_KEY]"),
        ("openai_api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
        ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
        ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
        ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
        (
            "jwt_token",
            re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
            "[REDACTED_JWT]",
        ),
        (
            "bearer_token",
            re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b", re.IGNORECASE),
            "Bearer [REDACTED_TOKEN]",
        ),
        ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
        # Vietnamese CCCD (12 consecutive digits)
        ("vn_cccd", re.compile(r"(?<!\d)\d{12}(?!\d)"), "[REDACTED_CCCD]"),
        # Vietnamese phone numbers: +84 (0) 912.345.678 / 0912345678 / 0912-345-678
        (
            "vn_phone",
            re.compile(r"(?:\+84|84|0)(?:[\s.\-]*\(0\))?(?:[\s.\-]*\d){9}\b"),
            "[REDACTED_PHONE]",
        ),
    ]

    @classmethod
    def redact(cls, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(redacted_text="")
        current = text
        detected: list[str] = []
        total_count = 0
        for pii_type, pattern, replacement in cls.PATTERNS:
            current, count = pattern.subn(replacement, current)
            if count > 0:
                detected.append(pii_type)
                total_count += count
        return RedactionResult(
            redacted_text=current,
            detected_types=detected,
            redaction_count=total_count,
        )

    @classmethod
    def redact_messages(
        cls,
        messages: list[dict[str, str]] | None,
    ) -> tuple[list[dict[str, str]] | None, list[str], int]:
        """Redact every message content entry in multi-turn LLM payloads."""
        if messages is None:
            return None, [], 0
        cleaned: list[dict[str, str]] = []
        detected_set: list[str] = []
        total = 0
        for msg in messages:
            copy_msg = dict(msg)
            res = cls.redact(str(copy_msg.get("content", "")))
            copy_msg["content"] = res.redacted_text
            cleaned.append(copy_msg)
            total += res.redaction_count
            for t in res.detected_types:
                if t not in detected_set:
                    detected_set.append(t)
        return cleaned, detected_set, total

    @staticmethod
    def mask_phone_overview(phone: str) -> str:
        """Mask phone number for ATS Kanban overview: +84 (0) 912.345.678 / 0912345678 -> 0912***678."""
        digits = re.sub(r"\D", "", phone)
        if digits.startswith("840") and len(digits) == 12:
            digits = digits[2:]
        elif digits.startswith("84") and len(digits) == 11:
            digits = "0" + digits[2:]
        if len(digits) >= 7:
            return f"{digits[:4]}***{digits[-3:]}"
        return "***"


class PolicyEngine:
    """Deterministic Stage-1 Policy-as-Code Gate (0 token — enforces hard rules outside LLM prompts)."""

    def __init__(self, policy_path: str):
        self.policy_path = Path(policy_path)
        self.policy: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        with self.policy_path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh)

    @property
    def version(self) -> str:
        return str(self.policy.get("version", "2.2.0"))

    @property
    def hard_veto_config(self) -> dict[str, Any]:
        return dict(self.policy["hard_veto"])

    @property
    def mcda_weights(self) -> dict[str, float]:
        return dict(self.policy["mcda"]["weights"])

    @property
    def min_confidence_margin(self) -> float:
        return float(self.policy["mcda"]["min_confidence_margin"])

    @property
    def max_debate_rounds(self) -> int:
        return int(self.policy["mcda"]["max_debate_rounds"])

    @property
    def earned_autonomy_config(self) -> dict[str, Any]:
        return dict(self.policy["earned_autonomy"])

    @property
    def gotcha_hygiene_config(self) -> dict[str, Any]:
        return dict(self.policy.get("gotcha_hygiene", {"min_similarity": 0.25, "require_scope_and_reason": True}))

    @property
    def move37_config(self) -> dict[str, Any]:
        return dict(
            self.policy.get(
                "move37",
                {"enabled_tiers": ["tier_2"], "enabled_task_types": ["architecture_tradeoff"]},
            )
        )

    @property
    def supervisor_config(self) -> dict[str, Any]:
        return dict(
            self.policy.get(
                "supervisor",
                {"enabled": True, "min_tool_calls": 6, "require_changes_or_tool_threshold": True},
            )
        )

    @property
    def finops_config(self) -> dict[str, Any]:
        return dict(
            self.policy.get(
                "finops",
                {
                    "soft_downgrade_ratio": 0.80,
                    "hard_stop_ratio": 1.00,
                    "cached_input_discount_ratio": 0.25,
                    "prefix_hash_ttl_sec": 86400,
                    "retry_max_attempts": 3,
                    "retry_base_delay_sec": 0.5,
                },
            )
        )

    @property
    def hitl_config(self) -> dict[str, Any]:
        return dict(
            self.policy.get(
                "hitl",
                {
                    "approval_ttl_hours": 24,
                    "fail_closed_on_expiry": True,
                    "require_diff_sha256": True,
                    "auto_gotcha_on_reject": True,
                    "default_budget_topup_usd": 2.00,
                    "default_budget_topup_tokens": 100000,
                },
            )
        )

    def evaluate_precheck(
        self,
        *,
        category: str,
        blast_radius_nodes: int,
        reversible: bool,
        max_security_risk: float,
        estimated_cost_usd: float = 0.0,
        estimated_tokens: int = 0,
        exposes_unencrypted_pii: bool = False,
        affects_production: bool = False,
        autonomy_demoted: bool = False,
    ) -> PolicyCheckResult:
        vetoes: list[str] = []
        hv = self.policy["hard_veto"]

        if exposes_unencrypted_pii and hv.get("block_unencrypted_pii", True):
            vetoes.append("pii_policy_violation: Unencrypted PII violates Nghị định 13/2023/NĐ-CP")

        if max_security_risk >= float(hv["max_security_risk"]):
            vetoes.append(
                f"high_security_risk: security_risk={max_security_risk} >= threshold {hv['max_security_risk']}"
            )

        if estimated_cost_usd > float(hv["max_run_budget_usd"]):
            vetoes.append(
                f"budget_exceeded: cost=${estimated_cost_usd:.4f} > cap ${hv['max_run_budget_usd']}"
            )

        if estimated_tokens > int(hv["max_run_tokens"]):
            vetoes.append(
                f"token_budget_exceeded: tokens={estimated_tokens} > cap {hv['max_run_tokens']}"
            )

        if (not reversible) and (affects_production or hv.get("block_irreversible_prod", True)):
            vetoes.append("irreversible_action: Non-reversible change requires Tier 3 human approval")

        if autonomy_demoted:
            vetoes.append("autonomy_demoted: Domain autonomy was demoted by Earned Autonomy monitor")

        if vetoes:
            return PolicyCheckResult(
                allowed=False,
                assigned_tier="tier_3",
                policy_version=self.version,
                veto_reasons=vetoes,
                requires_human_approval=True,
            )

        t1 = self.policy["autonomy_tiers"]["tier_1_full_autonomy"]
        if (
            reversible
            and blast_radius_nodes <= int(t1["max_blast_radius_nodes"])
            and max_security_risk <= float(t1["max_security_risk"])
            and category in t1["allowed_categories"]
        ):
            return PolicyCheckResult(
                allowed=True,
                assigned_tier="tier_1",
                policy_version=self.version,
                requires_human_approval=False,
            )

        t2 = self.policy["autonomy_tiers"]["tier_2_autonomous_with_audit"]
        if (
            reversible
            and blast_radius_nodes <= int(t2["max_blast_radius_nodes"])
            and max_security_risk <= float(t2["max_security_risk"])
        ):
            return PolicyCheckResult(
                allowed=True,
                assigned_tier="tier_2",
                policy_version=self.version,
                requires_human_approval=False,
            )

        return PolicyCheckResult(
            allowed=False,
            assigned_tier="tier_3",
            policy_version=self.version,
            veto_reasons=[
                f"blast_radius_exceeded: {blast_radius_nodes} nodes exceeds Tier 2 limit ({t2['max_blast_radius_nodes']})"
            ],
            requires_human_approval=True,
        )
