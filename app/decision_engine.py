import hashlib
import json
import uuid
from typing import Any

from pydantic import BaseModel, Field

from app.maas_router import infer_model_family
from app.memory import RedisEventBus, RelationalAuditGraphStore
from app.policy_engine import PolicyEngine


class AgentProposal(BaseModel):
    """Stage-2 All-Agents Independent Drafting (AAD) structured JSON proposal (with Move 37 & Assumption Ledger)."""

    option_id: str
    agent_role: str
    model_id: str
    summary: str
    sla_score: float = Field(ge=0.0, le=10.0)
    cost_score: float = Field(ge=0.0, le=10.0, description="0 = cheapest, 10 = most expensive")
    security_risk: float = Field(ge=0.0, le=10.0, description="0 = safest, 10 = critical vulnerability")
    reversibility: float = Field(ge=0.0, le=10.0, description="10 = instant rollback, 0 = irreversible")
    exposes_unencrypted_pii: bool = False
    assumptions: list[str] = Field(default_factory=list)
    considered_not_done: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    empirical_pass: bool | None = None
    empirical_latency_ms: float | None = None
    # ADLC 2.1 — Move 37 Challenger metadata (backward-compatible defaults)
    proposal_kind: str = "direct"  # direct | upstream_elimination | move_37
    broken_assumption: str | None = None
    cheap_test: str | None = None


class DecisionRequest(BaseModel):
    run_id: str
    topic: str
    domain_key: str = "architecture_tradeoff"
    category: str = "architecture_tradeoff"
    task_type: str = "architecture_tradeoff"  # knowledge_synthesis | architecture_tradeoff | empirical_code
    reversible: bool = True
    affects_production: bool = False
    estimated_cost_usd: float = 0.05
    estimated_tokens: int = 4000
    blast_radius_nodes: int = 4
    blast_radius_detail: dict[str, Any] = Field(default_factory=dict)
    gotcha_refs: list[str] = Field(default_factory=list)
    rollback_handle: str = "git:HEAD"
    diff_sha256: str = ""
    arbitrator_model: str = "openai/o3-mini"
    rounds_used: int = 1
    proposals: list[AgentProposal]


class XAIDecisionRecord(BaseModel):
    debate_id: int | None = None
    approval_id: str | None = None
    diff_sha256: str = ""
    run_id: str
    topic: str
    autonomy_tier: str
    resolution_protocol: str
    selected_option: str
    escalated_to_human: bool
    needs_followup_round: bool = False
    arbitrator_score: float
    confidence_margin: float
    heterogeneous_models_verified: bool
    move37_applicable: bool = False
    move37_present: bool = False
    move37_advisory: str | None = None
    assumptions_ledger: dict[str, Any] = Field(default_factory=dict)
    policy_version: str
    why: str
    alternatives_rejected: list[dict[str, Any]]
    blast_radius: dict[str, Any]
    model_lineage: dict[str, str]
    gotcha_refs: list[str]
    rollback_handle: str
    veto_reasons: list[str] = Field(default_factory=list)


class TeamDecisionEngine:
    """
    4-Stage ADLC 2.1 Team Decision Engine:
      Stage 1: Policy-as-Code Deterministic Pre-Check + Earned/Expiring Autonomy (expiry enforced on read)
      Stage 2: All-Agents Independent Drafting (Heterogeneous Models + Move 37 Challenger with Direct-Move trap filter)
      Stage 3: Adaptive Resolution (Collective Improvement / Normalized MCDA + Round-2 guard / Evidence-Backed Sandbox)
      Stage 4: Mandatory XAI Audit + Assumption Ledger + Full Proposals Snapshot persisted to PostgreSQL & Redis
    """

    def __init__(
        self,
        policy: PolicyEngine,
        db: RelationalAuditGraphStore,
        bus: RedisEventBus,
    ):
        self.policy = policy
        self.db = db
        self.bus = bus

    def compute_mcda_score(self, p: AgentProposal) -> float:
        w = self.policy.mcda_weights
        score = (
            w["sla"] * p.sla_score
            + w["cost"] * (10.0 - p.cost_score)
            + w["security"] * (10.0 - p.security_risk)
            + w["reversibility"] * p.reversibility
        )
        return round(score, 4)

    @staticmethod
    def _model_family(model_id: str) -> str:
        return infer_model_family(model_id)

    def _evaluate_move37_calibration(
        self,
        req: DecisionRequest,
        assigned_tier: str,
    ) -> tuple[bool, bool, str | None]:
        """Direct-Move trap calibration: Move 37 applies only to configured tiers & task types (e.g. tier_2 tradeoff)."""
        cfg = self.policy.move37_config
        enabled_tiers = set(cfg.get("enabled_tiers", ["tier_2"]))
        enabled_types = set(cfg.get("enabled_task_types", ["architecture_tradeoff"]))
        applicable = assigned_tier in enabled_tiers and req.task_type in enabled_types
        present = any(p.proposal_kind in ("move_37", "upstream_elimination") for p in req.proposals)
        advisory = None
        if applicable and not present:
            advisory = "Consider adding a Move-37 / Upstream-Elimination challenger before committing Tier-2 architecture."
        elif not applicable:
            advisory = "Direct-Move trap bypassed: Move 37 disabled for this tier/task_type."
        return applicable, present, advisory

    @staticmethod
    def _build_assumptions_ledger(winner: AgentProposal | None, proposals: list[AgentProposal]) -> dict[str, Any]:
        if winner is not None:
            return {
                "selected_option": winner.option_id,
                "assumptions": list(winner.assumptions),
                "considered_not_done": list(winner.considered_not_done),
                "broken_assumption": winner.broken_assumption,
                "cheap_test": winner.cheap_test,
            }
        all_assumptions = [a for p in proposals for a in p.assumptions]
        all_skipped = [s for p in proposals for s in p.considered_not_done]
        return {
            "selected_option": None,
            "assumptions": all_assumptions,
            "considered_not_done": all_skipped,
        }

    def evaluate(self, req: DecisionRequest) -> XAIDecisionRecord:
        if not req.proposals:
            raise ValueError("At least one AgentProposal is required")

        # Check Earned/Expiring Autonomy demotion AND expiry on read
        grant = self.db.get_autonomy_grant(req.domain_key)
        autonomy_demoted = bool(
            grant and (grant.get("current_tier") == "tier_3" or grant.get("is_expired") is True)
        )

        # Stage 1: Policy-as-Code Deterministic Pre-Check (0 token)
        safe_proposals: list[AgentProposal] = []
        vetoed_proposals: list[tuple[AgentProposal, list[str]]] = []
        hv = self.policy.policy["hard_veto"]

        for prop in req.proposals:
            prop_vetoes: list[str] = []
            if prop.exposes_unencrypted_pii and hv.get("block_unencrypted_pii", True):
                prop_vetoes.append("pii_policy_violation: Nghị định 13/2023/NĐ-CP")
            if prop.security_risk >= float(hv["max_security_risk"]):
                prop_vetoes.append(f"security_risk={prop.security_risk} >= {hv['max_security_risk']}")
            if prop_vetoes:
                vetoed_proposals.append((prop, prop_vetoes))
            else:
                safe_proposals.append(prop)

        lowest_risk = min(p.security_risk for p in req.proposals)
        any_safe = len(safe_proposals) > 0
        precheck = self.policy.evaluate_precheck(
            category=req.category,
            blast_radius_nodes=req.blast_radius_nodes,
            reversible=req.reversible,
            max_security_risk=lowest_risk if any_safe else max(p.security_risk for p in req.proposals),
            estimated_cost_usd=req.estimated_cost_usd,
            estimated_tokens=req.estimated_tokens,
            exposes_unencrypted_pii=(not any_safe) and any(p.exposes_unencrypted_pii for p in req.proposals),
            affects_production=req.affects_production,
            autonomy_demoted=autonomy_demoted,
        )

        # Stage 2: Verify Model Heterogeneity & Move 37 Calibration
        model_lineage = {p.agent_role: p.model_id for p in req.proposals}
        model_lineage["arbitrator"] = req.arbitrator_model
        distinct_families = {self._model_family(m) for m in model_lineage.values()}
        heterogeneous_ok = len(distinct_families) >= 2
        m37_applicable, m37_present, m37_advisory = self._evaluate_move37_calibration(req, precheck.assigned_tier)

        secops_prop = next((p for p in req.proposals if "secops" in p.agent_role.lower()), req.proposals[-1])
        techlead_prop = next((p for p in req.proposals if "tech" in p.agent_role.lower()), req.proposals[0])
        proposals_snapshot = [
            {**p.model_dump(), "mcda_score": self.compute_mcda_score(p)} for p in req.proposals
        ]

        # Hard Veto or Tier 3 Escalation from Stage 1
        if precheck.requires_human_approval or not safe_proposals:
            veto_reasons = list(precheck.veto_reasons)
            if not safe_proposals:
                veto_reasons.append("all_proposals_violated_hard_security_or_pii_veto")
            rejected = [
                {
                    "option_id": p.option_id,
                    "agent_role": p.agent_role,
                    "mcda_score": self.compute_mcda_score(p),
                    "rejected_reason": "; ".join(reasons) if reasons else "escalated_by_policy_gate",
                }
                for p, reasons in (
                    vetoed_proposals + [(sp, ["blocked_by_global_policy_gate"]) for sp in safe_proposals]
                )
            ]
            result = XAIDecisionRecord(
                run_id=req.run_id,
                topic=req.topic,
                autonomy_tier="tier_3",
                resolution_protocol="policy_hard_veto",
                selected_option="ESCALATED_HUMAN_GATE",
                escalated_to_human=True,
                needs_followup_round=False,
                arbitrator_score=0.0,
                confidence_margin=0.0,
                heterogeneous_models_verified=heterogeneous_ok,
                move37_applicable=m37_applicable,
                move37_present=m37_present,
                move37_advisory=m37_advisory,
                assumptions_ledger=self._build_assumptions_ledger(None, req.proposals),
                policy_version=self.policy.version,
                why=f"Tier 3 HITL triggered by Policy-as-Code v{self.policy.version}: {'; '.join(veto_reasons)}",
                alternatives_rejected=rejected,
                blast_radius=req.blast_radius_detail or {"impacted_count": req.blast_radius_nodes},
                model_lineage=model_lineage,
                gotcha_refs=req.gotcha_refs,
                rollback_handle=req.rollback_handle,
                veto_reasons=veto_reasons,
            )
            return self._persist(
                result,
                secops_prop.summary,
                techlead_prop.summary,
                req.rounds_used,
                proposals_snapshot,
                domain_key=req.domain_key,
                requested_diff_sha256=req.diff_sha256,
            )

        # Stage 3: Adaptive Resolution Protocol
        needs_followup = False
        if req.task_type == "empirical_code" and any(p.empirical_pass is not None for p in safe_proposals):
            protocol = "evidence_sandbox_benchmark"
            ranked = sorted(
                safe_proposals,
                key=lambda p: (
                    1 if p.empirical_pass else 0,
                    -(p.empirical_latency_ms if p.empirical_latency_ms is not None else 999999.0),
                    self.compute_mcda_score(p),
                ),
                reverse=True,
            )
            winner = ranked[0]
            top_score = self.compute_mcda_score(winner)
            margin = (
                round(top_score - self.compute_mcda_score(ranked[1]), 4)
                if len(ranked) > 1
                else 10.0
            )
            escalate = not bool(winner.empirical_pass)
            why = (
                f"Evidence-Backed Sandbox Benchmark selected '{winner.option_id}' "
                f"(empirical_pass={winner.empirical_pass}, latency_ms={winner.empirical_latency_ms}, mcda={top_score})."
            )
        elif req.task_type == "knowledge_synthesis":
            protocol = "collective_improvement"
            scored = sorted(
                [(p, self.compute_mcda_score(p)) for p in safe_proposals],
                key=lambda x: x[1],
                reverse=True,
            )
            winner, top_score = scored[0]
            margin = round(top_score - scored[1][1], 4) if len(scored) > 1 else 10.0
            escalate = False
            why = (
                f"Collective Improvement (1-round synthesis) selected primary baseline '{winner.option_id}' "
                f"(score={top_score}) incorporating {len(safe_proposals)} independent drafts."
            )
        else:
            protocol = "mcda_arbitrator"
            scored = sorted(
                [(p, self.compute_mcda_score(p)) for p in safe_proposals],
                key=lambda x: x[1],
                reverse=True,
            )
            winner, top_score = scored[0]
            second_score = scored[1][1] if len(scored) > 1 else 0.0
            margin = round(top_score - second_score, 4) if len(scored) > 1 else 10.0

            # Confidence margin & max-rounds anti-deadlock check (fixes premature Round-1 win)
            low_margin = len(scored) > 1 and margin < self.policy.min_confidence_margin
            exceeded_rounds = req.rounds_used >= self.policy.max_debate_rounds
            escalate = low_margin and exceeded_rounds
            needs_followup = low_margin and not exceeded_rounds

            if escalate:
                why = (
                    f"Low confidence margin ({margin:.2f} < {self.policy.min_confidence_margin}) "
                    f"after {req.rounds_used} rounds (max={self.policy.max_debate_rounds}) -> Tier 3 HITL escalation."
                )
            elif needs_followup:
                why = (
                    f"Low confidence margin ({margin:.2f} < {self.policy.min_confidence_margin}) "
                    f"at round {req.rounds_used}/{self.policy.max_debate_rounds} -> requires targeted Round 2 rebuttal."
                )
            else:
                why = (
                    f"MCDA Arbitrator ({req.arbitrator_model}) selected '{winner.option_id}' "
                    f"(kind={winner.proposal_kind}, score={top_score:.2f}, margin={margin:.2f}, "
                    f"policy=v{self.policy.version}, gotchas={req.gotcha_refs})."
                )

        alternatives_rejected: list[dict[str, Any]] = []
        for p in safe_proposals:
            if escalate or needs_followup or p.option_id != winner.option_id:
                reason = "lower_mcda_or_empirical_rank"
                if escalate:
                    reason = "deadlock_low_margin"
                elif needs_followup:
                    reason = "pending_round2_rebuttal"
                alternatives_rejected.append(
                    {
                        "option_id": p.option_id,
                        "agent_role": p.agent_role,
                        "proposal_kind": p.proposal_kind,
                        "mcda_score": self.compute_mcda_score(p),
                        "rejected_reason": reason,
                    }
                )
        for vp, reasons in vetoed_proposals:
            alternatives_rejected.append(
                {
                    "option_id": vp.option_id,
                    "agent_role": vp.agent_role,
                    "proposal_kind": vp.proposal_kind,
                    "mcda_score": self.compute_mcda_score(vp),
                    "rejected_reason": f"hard_veto: {'; '.join(reasons)}",
                }
            )

        selected_opt = "ESCALATED_HUMAN_GATE" if escalate else ("PENDING_ROUND_2" if needs_followup else winner.option_id)
        final_winner = None if (escalate or needs_followup) else winner
        result = XAIDecisionRecord(
            run_id=req.run_id,
            topic=req.topic,
            autonomy_tier="tier_3" if escalate else precheck.assigned_tier,
            resolution_protocol=protocol,
            selected_option=selected_opt,
            escalated_to_human=escalate,
            needs_followup_round=needs_followup,
            arbitrator_score=0.0 if (escalate or needs_followup) else top_score,
            confidence_margin=margin,
            heterogeneous_models_verified=heterogeneous_ok,
            move37_applicable=m37_applicable,
            move37_present=m37_present,
            move37_advisory=m37_advisory,
            assumptions_ledger=self._build_assumptions_ledger(final_winner, req.proposals),
            policy_version=self.policy.version,
            why=why,
            alternatives_rejected=alternatives_rejected,
            blast_radius=req.blast_radius_detail or {"impacted_count": req.blast_radius_nodes},
            model_lineage=model_lineage,
            gotcha_refs=req.gotcha_refs,
            rollback_handle=req.rollback_handle,
            veto_reasons=["low_confidence_margin_after_max_rounds"] if escalate else [],
        )
        return self._persist(
            result,
            secops_prop.summary,
            techlead_prop.summary,
            req.rounds_used,
            proposals_snapshot,
            domain_key=req.domain_key,
            requested_diff_sha256=req.diff_sha256,
        )

    @staticmethod
    def _compute_decision_digest(topic: str, proposals_snapshot: list[dict[str, Any]]) -> str:
        raw = json.dumps({"topic": topic, "proposals": proposals_snapshot}, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _persist(
        self,
        result: XAIDecisionRecord,
        proposal_secops: str,
        proposal_techlead: str,
        rounds_used: int,
        proposals_snapshot: list[dict[str, Any]],
        *,
        domain_key: str = "architecture_tradeoff",
        requested_diff_sha256: str = "",
    ) -> XAIDecisionRecord:
        debate_id = self.db.record_debate(
            {
                "run_id": result.run_id,
                "topic": result.topic,
                "autonomy_tier": result.autonomy_tier,
                "resolution_protocol": result.resolution_protocol,
                "proposal_secops": proposal_secops,
                "proposal_techlead": proposal_techlead,
                "selected_option": result.selected_option,
                "rationale": result.why,
                "alternatives_rejected": result.alternatives_rejected,
                "assumptions_ledger": result.assumptions_ledger,
                "proposals_snapshot": proposals_snapshot,
                "blast_radius": result.blast_radius,
                "model_lineage": result.model_lineage,
                "gotcha_refs": result.gotcha_refs,
                "policy_version": result.policy_version,
                "rollback_handle": result.rollback_handle,
                "arbitrator_score": result.arbitrator_score,
                "confidence_margin": result.confidence_margin,
                "rounds_used": rounds_used,
                "needs_followup_round": result.needs_followup_round,
                "move37_applicable": result.move37_applicable,
                "move37_present": result.move37_present,
                "escalated_to_human": result.escalated_to_human,
            }
        )
        result.debate_id = debate_id

        # ADLC 2.2 Closed-Loop HITL: auto-open PENDING ticket with anti-TOCTOU diff_sha256 & 24h TTL
        if result.escalated_to_human and hasattr(self.db, "create_human_approval"):
            effective_sha = requested_diff_sha256.strip() or self._compute_decision_digest(
                result.topic, proposals_snapshot
            )
            approval_id = f"hitl-dec-{uuid.uuid4().hex[:10]}"
            ttl_hours = int(self.policy.hitl_config.get("approval_ttl_hours", 24))
            self.db.create_human_approval(
                approval_id=approval_id,
                run_id=result.run_id,
                debate_id=debate_id,
                approval_type="tier3_decision",
                domain_key=domain_key,
                diff_sha256=effective_sha,
                summary=result.why,
                payload={
                    "topic": result.topic,
                    "veto_reasons": result.veto_reasons,
                    "model_lineage": result.model_lineage,
                    "blast_radius": result.blast_radius,
                    "proposals_count": len(proposals_snapshot),
                },
                ttl_hours=ttl_hours,
            )
            result.approval_id = approval_id
            result.diff_sha256 = effective_sha
            self.bus.publish_event(
                run_id=result.run_id,
                actor="team_decision_engine",
                event_type="hitl.approval_requested",
                payload={
                    "approval_id": approval_id,
                    "debate_id": debate_id,
                    "domain_key": domain_key,
                    "diff_sha256": effective_sha,
                    "ttl_hours": ttl_hours,
                },
            )

        self.bus.publish_event(
            run_id=result.run_id,
            actor="team_decision_engine",
            event_type="decision.recorded",
            payload={
                "debate_id": debate_id,
                "approval_id": result.approval_id,
                "topic": result.topic,
                "tier": result.autonomy_tier,
                "selected_option": result.selected_option,
                "escalated_to_human": result.escalated_to_human,
                "needs_followup_round": result.needs_followup_round,
                "move37_present": result.move37_present,
                "assumptions_ledger": result.assumptions_ledger,
                "score": result.arbitrator_score,
            },
        )
        return result
