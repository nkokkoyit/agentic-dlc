import hashlib
import json
import re
import time
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel

from app.config import Settings

# Reference USD pricing per 1M tokens (input, output) for MaaS cost tracking & tiering comparison
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    # CLIProxyAPI standard bare model IDs (Claude, Gemini, OpenAI/Codex, Qwen, Grok, DeepSeek)
    "claude-sonnet-5-5": (3.00, 15.00),
    "claude-opus-5-5": (5.00, 25.00),
    "claude-haiku-5-5": (0.80, 4.00),
    "claude-fable-5-2": (2.50, 12.50),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-opus-4-6": (5.00, 25.00),
    "claude-opus-4-5": (5.00, 25.00),
    "claude-haiku-4-5": (0.80, 4.00),
    "gemini-4-hydrogen-xhigh": (2.00, 12.00),
    "gemini-4-hydrogen-high": (1.25, 10.00),
    "gemini-4-hydrogen-medium": (1.00, 6.00),
    "gemini-4-hydrogen-low": (0.50, 3.00),
    "gemini-3.8-flash-tiered": (0.20, 0.80),
    "gemini-3-flash": (0.15, 0.60),
    "gemini-3.5-flash-lite": (0.10, 0.40),
    "gemini-3.1-flash-lite": (0.08, 0.30),
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.5-flash-thinking": (0.30, 2.50),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-flash-lite": (0.08, 0.30),
    "gemini-3-pro-preview": (1.25, 10.00),
    "gemini-3-flash-preview": (0.15, 0.60),
    "gpt-6.2-sol": (1.75, 10.00),
    "gpt-6.2-astra": (2.50, 12.00),
    "gpt-6.1-sol": (1.50, 8.00),
    "gpt-6.1-terra": (1.25, 6.00),
    "gpt-6-sol": (1.50, 8.00),
    "gpt-6-astra": (2.50, 12.00),
    "gpt-6-luna": (0.25, 1.00),
    "gpt-6-chat-thinking": (1.50, 8.00),
    "gpt-5.6-sol": (1.25, 6.00),
    "gpt-5.6-luna": (0.20, 0.80),
    "gpt-5.6-terra": (0.30, 1.20),
    "gpt-5": (1.25, 10.00),
    "gpt-5.2-codex": (1.50, 10.00),
    "gpt-5-mini": (0.25, 2.00),
    "o3-mini": (1.10, 4.40),
    "o4-mini": (1.10, 4.40),
    "qwen3-coder-plus": (0.25, 1.00),
    "qwen-2.5-coder-32b-instruct": (0.18, 0.18),
    "deepseek-reasoner": (0.55, 2.19),
    "deepseek-chat": (0.27, 1.10),
    "grok-4": (3.00, 15.00),
    # Legacy prefixed / multi-provider IDs
    "cx/gpt-6-astra": (3.00, 15.00),
    "cx/gpt-6-sol": (2.00, 10.00),
    "cx/gpt-5.6-sol-review": (1.50, 6.00),
    "cx/gpt-5.6-terra-review": (1.20, 4.80),
    "Farm": (1.10, 4.40),
    "cx/gpt-6-luna": (0.20, 0.60),
    "cx/gpt-5.6-terra": (0.25, 0.75),
    "anthropic/claude-sonnet-4": (3.00, 15.00),
    "ag/claude-sonnet-5-5": (3.00, 15.00),
    "google/gemini-2.5-pro": (1.25, 10.00),
    "ag/gemini-4-argon-high": (1.25, 10.00),
    "openai/o3-mini": (1.10, 4.40),
    "qwen/qwen-2.5-coder-32b-instruct": (0.18, 0.18),
    "ag/gemini-3.8-flash-low": (0.15, 0.60),
}

_R2_TOKEN_BUDGET_RE = re.compile(
    r"\b(?:token\s+budget|remaining\s+tokens?|tokens?\s+left|within\s+\d+\s+tokens?)\b",
    re.IGNORECASE,
)

_REVIEW_TOKEN_RE = re.compile(r"(?:^|[-_/])review(?:$|[-_/])", re.IGNORECASE)
_NON_CHAT_MODEL_RE = re.compile(
    r"(?:^tab_|[-_/]image(?:$|[-_/])|embedding|whisper|\btts\b|audio|realtime|moderation|sonar)",
    re.IGNORECASE,
)


def infer_model_family(model_id: str) -> str:
    low = model_id.lower()
    if "claude" in low or "fable" in low or "opus" in low or "sonnet" in low or "haiku" in low:
        return "anthropic"
    if "gemini" in low:
        return "google"
    if "qwen" in low:
        return "qwen"
    if "deepseek" in low:
        return "deepseek"
    if "grok" in low:
        return "xai"
    if "glm" in low:
        return "zhipu"
    if "kimi" in low:
        return "moonshot"
    if "llama" in low or "muse" in low:
        return "meta"
    if _REVIEW_TOKEN_RE.search(low):
        return "openai_review"
    if "gpt" in low or "codex" in low or "o3" in low or "o4" in low or "o1" in low:
        return "openai"
    if "/" not in model_id:
        return f"combo:{model_id}"
    return model_id.split("/")[0].lower()


def recommend_heterogeneous_roster(models: list[str]) -> dict[str, Any]:
    """Select up to 4 distinct chat/coding model families from live /v1/models for Anti-Bias ADLC roles."""
    raw_clean = [m.strip() for m in models if isinstance(m, str) and m.strip()]
    clean = [m for m in raw_clean if not _NON_CHAT_MODEL_RE.search(m)] or raw_clean
    if not clean:
        return {"roster": {}, "families": {}, "distinct_family_count": 0, "anti_bias_ready": False}

    def pick_first(predicates: list[Any], used_families: set[str], *, allow_reuse: bool = False) -> str | None:
        for pred in predicates:
            for mid in clean:
                fam = infer_model_family(mid)
                if not allow_reuse and fam in used_families:
                    continue
                if pred(mid.lower(), fam):
                    return mid
        return None

    used: set[str] = set()
    roster: dict[str, str] = {}

    planner = pick_first(
        [
            lambda low, fam: fam == "anthropic" and "sonnet" in low,
            lambda low, fam: fam == "anthropic" and "opus" in low,
            lambda low, fam: fam == "anthropic",
        ],
        used,
    )
    if planner:
        roster["planner"] = planner
        used.add(infer_model_family(planner))

    secops = pick_first(
        [
            lambda low, fam: fam == "google" and "pro" in low,
            lambda low, fam: fam == "google" and "hydrogen-high" in low,
            lambda low, fam: fam == "google" and "argon" in low,
            lambda low, fam: fam == "google" and "thinking" in low,
            lambda low, fam: fam == "google",
        ],
        used,
    )
    if secops:
        roster["secops"] = secops
        used.add(infer_model_family(secops))

    arbitrator = pick_first(
        [
            lambda low, fam: fam == "openai" and ("o3" in low or "o4" in low),
            lambda low, fam: fam == "openai" and ("gpt-6.2-sol" in low or "gpt-6-chat-thinking" in low),
            lambda low, fam: fam == "openai" and ("codex" in low or "gpt-6" in low or "gpt-5" in low),
            lambda low, fam: fam == "openai",
            lambda low, fam: fam == "xai",
        ],
        used,
    )
    if arbitrator:
        roster["arbitrator"] = arbitrator
        used.add(infer_model_family(arbitrator))

    code_small = pick_first(
        [
            lambda low, fam: fam == "qwen" and "coder" in low,
            lambda low, fam: fam == "qwen",
            lambda low, fam: fam == "deepseek",
            lambda low, fam: "flash-lite" in low or "mini" in low or "haiku" in low,
            lambda low, fam: "flash" in low,
        ],
        used,
    )
    if not code_small:
        code_small = pick_first(
            [
                lambda low, fam: "flash-lite" in low,
                lambda low, fam: "haiku" in low or "luna" in low or "mini" in low,
                lambda low, fam: "flash" in low,
                lambda low, fam: True,
            ],
            used,
            allow_reuse=True,
        )
    if code_small:
        roster["code_small"] = code_small

    # Backfill any missing role if gateway exposes fewer families
    for role in ("planner", "secops", "arbitrator", "code_small"):
        if role not in roster:
            fallback = pick_first([lambda _l, _f: True], {infer_model_family(v) for v in roster.values()})
            roster[role] = fallback or clean[0]

    families = {k: infer_model_family(v) for k, v in roster.items()}
    return {
        "roster": roster,
        "families": families,
        "distinct_family_count": len(set(families.values())),
        "anti_bias_ready": len({families["planner"], families["secops"], families["arbitrator"]}) >= 3,
    }


def filter_chat_models(models: list[str]) -> list[str]:
    """Filter raw /v1/models IDs to chat/coding-capable models (excluding image, embedding, tab, TTS)."""
    raw_clean = [m.strip() for m in models if isinstance(m, str) and m.strip()]
    seen: set[str] = set()
    unique: list[str] = []
    for mid in raw_clean:
        if mid not in seen:
            seen.add(mid)
            unique.append(mid)
    filtered = [m for m in unique if not _NON_CHAT_MODEL_RE.search(m)]
    return filtered or unique


def select_model_from_available(
    models: list[str],
    *,
    role: str = "coder",
    requested_model: str | None = None,
    exclude_families: set[str] | None = None,
) -> dict[str, Any]:
    """
    Dynamically select an execution model + an anti-bias cross-family reviewer model
    strictly from the live available model list exposed by CLIProxyAPI (/v1/models).
    """
    chat_models = filter_chat_models(models)
    if not chat_models:
        raise ValueError("No chat/coding models available from proxy /v1/models")

    excluded = {f.strip().lower() for f in (exclude_families or set()) if f and f.strip()}
    role_norm = (role or "coder").strip().lower()

    if requested_model and requested_model.strip():
        req_id = requested_model.strip()
        if req_id not in chat_models:
            raise ValueError(
                f"Requested model '{req_id}' is not in the live proxy available models ({len(chat_models)} chat models)."
            )
        selected = req_id
        selection_reason = "explicit_requested_model_verified_live"
    else:
        roster_info = recommend_heterogeneous_roster(chat_models)
        roster = roster_info.get("roster", {})

        def _pick(predicates: list[Any], blocked_fams: set[str], *, allow_reuse: bool = False) -> str | None:
            for pred in predicates:
                for mid in chat_models:
                    fam = infer_model_family(mid)
                    if not allow_reuse and fam in blocked_fams:
                        continue
                    if pred(mid.lower(), fam):
                        return mid
            return None

        if role_norm in ("planner", "secops", "arbitrator", "code_small") and role_norm in roster:
            candidate = roster[role_norm]
            if infer_model_family(candidate) not in excluded:
                selected = candidate
                selection_reason = f"heterogeneous_roster:{role_norm}"
            else:
                selected = _pick([lambda _l, _f: True], excluded, allow_reuse=False) or candidate
                selection_reason = f"heterogeneous_roster_non_excluded:{role_norm}"
        elif role_norm in ("coder", "worker", "runner"):
            selected = (
                _pick(
                    [
                        lambda low, fam: fam == "anthropic" and "sonnet-5" in low and low.endswith("-5"),
                        lambda low, fam: fam == "anthropic" and "sonnet" in low,
                        lambda low, fam: fam == "openai" and ("gpt-6.3" in low or "gpt-6.2-sol" in low or "gpt-6.2-astra" in low),
                        lambda low, fam: fam == "openai" and ("codex" in low or "gpt-6" in low),
                        lambda low, fam: fam == "google" and ("hydrogen-high" in low or "2.5-pro" in low),
                        lambda low, fam: fam == "qwen" and "coder" in low,
                        lambda low, fam: fam == "deepseek",
                        lambda _l, _f: True,
                    ],
                    excluded,
                    allow_reuse=False,
                )
                or chat_models[0]
            )
            selection_reason = "dynamic_coder_preference_from_proxy"
        elif role_norm in ("reviewer", "verifier"):
            selected = (
                _pick(
                    [
                        lambda low, fam: fam == "openai_review" or "auto-review" in low,
                        lambda low, fam: fam == "google" and ("hydrogen-high" in low or "2.5-pro" in low),
                        lambda low, fam: fam == "openai" and ("gpt-6.2-sol" in low or "gpt-6-chat-thinking" in low or "o3" in low),
                        lambda low, fam: fam == "anthropic" and "sonnet" in low,
                        lambda _l, _f: True,
                    ],
                    excluded,
                    allow_reuse=False,
                )
                or chat_models[0]
            )
            selection_reason = "dynamic_cross_family_reviewer_from_proxy"
        else:
            selected = _pick([lambda _l, _f: True], excluded, allow_reuse=False) or chat_models[0]
            selection_reason = f"dynamic_default_from_proxy:{role_norm}"

    selected_family = infer_model_family(selected)
    # Pair with a distinct-family reviewer model for independent verification (anti-bias)
    reviewer_blocked = excluded | {selected_family}
    reviewer_model = None
    for pred in (
        lambda low, fam: fam == "google" and ("hydrogen-high" in low or "2.5-pro" in low),
        lambda low, fam: fam == "openai" and ("gpt-6.2-sol" in low or "gpt-6.1-sol" in low or "gpt-6-chat" in low),
        lambda low, fam: fam == "anthropic" and ("sonnet-5" in low or "sonnet" in low or "opus" in low),
        lambda low, fam: fam == "google" and ("3-flash" in low or "flash-lite" in low),
        lambda low, fam: fam == "openai" and "gpt-6" in low,
        lambda low, fam: fam == "openai_review" or "auto-review" in low,
        lambda low, fam: True,
    ):
        for mid in chat_models:
            fam = infer_model_family(mid)
            if fam in reviewer_blocked:
                continue
            if pred(mid.lower(), fam):
                reviewer_model = mid
                break
        if reviewer_model:
            break
    if not reviewer_model:
        reviewer_model = selected
    reviewer_family = infer_model_family(reviewer_model)

    return {
        "role": role_norm,
        "selected_model": selected,
        "selected_family": selected_family,
        "reviewer_model": reviewer_model,
        "reviewer_family": reviewer_family,
        "anti_bias_verified": selected_family != reviewer_family,
        "selection_reason": selection_reason,
        "available_count": len(chat_models),
        "available_chat_models": chat_models,
    }


class RouteDecision(BaseModel):
    gateway: str = "cliproxy"
    gateway_base_url: str
    task_kind: str
    role: str
    model_id: str
    model_family: str
    mode: str  # live_cliproxy | live_9router | mock_dry_run
    estimated_cost_usd: float
    baseline_reasoning_cost_usd: float
    savings_pct: float


class CLIProxyMaaSGateway:
    """
    CLIProxyAPI MaaS Gateway (OpenAI-compatible /v1, with backward-compatible 9Router fallback):
      - Connects to remote CLIProxyAPI (e.g. https://gateway.example.com/v1) or local Docker container
      - Supports heterogeneous 4-family model routing, live /v1/models discovery & CPA trace headers
      - ADLC 2.2: R3 Prompt-Cache Prefix Guard (Redis 24h TTL), R2 inline token-budget detector,
        cached_tokens 25% discount, exponential retry + code_small fallback, and gated Supervisor Review.
    """

    TASK_TO_ROLE: ClassVar[dict[str, str]] = {
        "dag_planning": "planner",
        "resume_parser_prompt": "planner",
        "architecture_design": "planner",
        "market_research": "planner",
        "move37_challenger": "planner",
        "harden_delusional": "planner",
        "security_audit": "secops",
        "redteam_verification": "secops",
        "debate_arbitration": "arbitrator",
        "crud_boilerplate": "code_small",
        "unit_test_gen": "code_small",
        "lint_fix": "code_small",
        "tdd_fix": "code_small",
        "supervisor_check": "code_small",
    }

    MAX_LOCAL_PREFIX_KEYS: ClassVar[int] = 1024
    RETRYABLE_STATUS_CODES: ClassVar[frozenset[int]] = frozenset({429, 502, 503, 504})

    def __init__(
        self,
        settings: Settings,
        bus: Any | None = None,
        *,
        prefix_ttl_sec: int = 86400,
        cached_discount_ratio: float = 0.25,
        retry_max_attempts: int = 3,
        retry_base_delay_sec: float = 0.5,
    ):
        self.settings = settings
        self.bus = bus
        self.prefix_ttl_sec = prefix_ttl_sec
        self.cached_discount_ratio = cached_discount_ratio
        self.retry_max_attempts = max(1, retry_max_attempts)
        self.retry_base_delay_sec = max(0.0, retry_base_delay_sec)
        # Bounded local LRU fallback when Redis is unavailable (prevents unbounded RAM growth)
        self._prefix_hashes: dict[tuple[str, str, str], str] = {}
        self._models_cache: dict[str, Any] | None = None
        self._models_cache_ts: float = 0.0

    @property
    def gateway_name(self) -> str:
        name, _, _ = self.settings.resolve_llm_gateway()
        return name

    @property
    def base_url(self) -> str:
        _, url, _ = self.settings.resolve_llm_gateway()
        return url

    @property
    def api_key(self) -> str:
        _, _, key = self.settings.resolve_llm_gateway()
        return key

    def get_model_for_role(self, role: str) -> str:
        mapping = {
            "planner": self.settings.adlc_model_planner,
            "secops": self.settings.adlc_model_secops,
            "arbitrator": self.settings.adlc_model_arbitrator,
            "code_small": self.settings.adlc_model_code_small,
        }
        return mapping.get(role, self.settings.adlc_model_code_small)

    @staticmethod
    def estimate_cost(
        model_id: str,
        tokens_in: int,
        tokens_out: int,
        cached_tokens: int = 0,
        cached_discount_ratio: float = 0.25,
    ) -> float:
        """Compute USD cost with real prompt-cache discount applied to cached_tokens."""
        in_price, out_price = MODEL_PRICING_PER_1M.get(model_id, (0.5, 1.5))
        safe_cached = min(max(0, cached_tokens), max(0, tokens_in))
        uncached_in = max(0, tokens_in - safe_cached)
        effective_in = uncached_in + (safe_cached * max(0.0, min(1.0, cached_discount_ratio)))
        return round((effective_in / 1_000_000.0) * in_price + (max(0, tokens_out) / 1_000_000.0) * out_price, 6)

    def _auth_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "adlc-control-plane/2.3",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def check_cache_prefix(
        self,
        run_id: str | None,
        role: str,
        system_prompt: str,
        channel: str = "worker",
    ) -> tuple[bool, bool]:
        """Return (cache_prefix_changed, r2_token_budget_warning) backed by Redis TTL 24h (with bounded local fallback)."""
        r2_warn = bool(_R2_TOKEN_BUDGET_RE.search(system_prompt))
        if not run_id:
            return False, r2_warn
        digest = hashlib.sha256(system_prompt.encode("utf-8")).hexdigest()[:16]

        if self.bus is not None and hasattr(self.bus, "check_and_set_prefix_hash"):
            try:
                changed = bool(
                    self.bus.check_and_set_prefix_hash(
                        run_id=run_id,
                        role=role,
                        channel=channel,
                        digest=digest,
                        ttl_sec=self.prefix_ttl_sec,
                    )
                )
                return changed, r2_warn
            except (OSError, RuntimeError, ValueError):
                pass

        key = (run_id, role, channel)
        prev = self._prefix_hashes.get(key)
        if key in self._prefix_hashes:
            del self._prefix_hashes[key]
        elif len(self._prefix_hashes) >= self.MAX_LOCAL_PREFIX_KEYS:
            oldest_key = next(iter(self._prefix_hashes))
            del self._prefix_hashes[oldest_key]
        self._prefix_hashes[key] = digest
        return (prev is not None and prev != digest), r2_warn

    @staticmethod
    def evaluate_budget_state(
        *,
        usage: dict[str, Any],
        base_max_usd: float,
        base_max_tokens: int,
        soft_downgrade_ratio: float = 0.80,
        hard_stop_ratio: float = 1.00,
    ) -> dict[str, Any]:
        """Evaluate runtime run budget: <80% normal, 80-99.9% graceful downgrade to code_small, >=100% hard stop."""
        effective_usd_cap = max(0.000001, float(base_max_usd) + float(usage.get("topup_usd", 0.0)))
        effective_tok_cap = max(1, int(base_max_tokens) + int(usage.get("topup_tokens", 0)))
        cost_used = float(usage.get("cost_usd_used", 0.0))
        tokens_used = int(usage.get("tokens_used", 0))

        usd_ratio = cost_used / effective_usd_cap
        tok_ratio = tokens_used / effective_tok_cap
        max_ratio = max(usd_ratio, tok_ratio)

        hard_stopped = max_ratio >= hard_stop_ratio
        graceful_downgrade = (not hard_stopped) and (max_ratio >= soft_downgrade_ratio)
        return {
            "hard_stopped": hard_stopped,
            "graceful_downgrade": graceful_downgrade,
            "cost_usd_used": round(cost_used, 6),
            "effective_usd_cap": round(effective_usd_cap, 6),
            "tokens_used": tokens_used,
            "effective_tokens_cap": effective_tok_cap,
            "utilization_ratio": round(max_ratio, 4),
        }

    def probe_gateway(self) -> dict[str, Any]:
        url = f"{self.base_url}/models"
        gw = self.gateway_name
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(url, headers=self._auth_headers())
                reachable = resp.status_code in (200, 401, 403)
                models_count = len(resp.json().get("data", [])) if resp.status_code == 200 else None
                out: dict[str, Any] = {
                    "ok": reachable,
                    "gateway": gw,
                    "base_url": self.base_url,
                    "http_status": resp.status_code,
                    "api_key_enforced": resp.status_code in (401, 403),
                    "api_key_configured": bool(self.api_key),
                    "discovered_models_count": models_count,
                }
                cpa_ver = resp.headers.get("x-cpa-version") or resp.headers.get("x-server-version")
                if cpa_ver:
                    out["cpa_version"] = cpa_ver
                return out
        except (httpx.HTTPError, ValueError, OSError) as exc:
            return {
                "ok": False,
                "gateway": gw,
                "base_url": self.base_url,
                "error": str(exc),
                "api_key_configured": bool(self.api_key),
            }

    def discover_models(self) -> dict[str, Any]:
        url = f"{self.base_url}/models"
        gw = self.gateway_name
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(url, headers=self._auth_headers())
            cpa_ver = resp.headers.get("x-cpa-version") or resp.headers.get("x-server-version")
            if resp.status_code == 200:
                data = resp.json().get("data", [])
                model_ids = [m.get("id") for m in data if isinstance(m, dict) and m.get("id")]
                out: dict[str, Any] = {
                    "gateway": gw,
                    "base_url": self.base_url,
                    "status": "ok",
                    "count": len(model_ids),
                    "models": model_ids,
                    "recommended_heterogeneous_roster": recommend_heterogeneous_roster(model_ids),
                }
                if cpa_ver:
                    out["cpa_version"] = cpa_ver
                return out
            return {
                "gateway": gw,
                "base_url": self.base_url,
                "status": f"http_{resp.status_code}",
                "count": 0,
                "models": [],
                **({"cpa_version": cpa_ver} if cpa_ver else {}),
            }

    def get_available_models_cached(self, *, force_refresh: bool = False, ttl_sec: int = 60) -> dict[str, Any]:
        """Return live /v1/models discovery from CLIProxyAPI with short TTL caching."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._models_cache is not None
            and (now - self._models_cache_ts) < max(1, ttl_sec)
        ):
            return self._models_cache
        try:
            disc = self.discover_models()
        except (httpx.HTTPError, ValueError, OSError) as exc:
            disc = {
                "gateway": self.gateway_name,
                "base_url": self.base_url,
                "status": "error",
                "error": str(exc),
                "count": 0,
                "models": [],
            }
        if disc.get("status") == "ok" and disc.get("models"):
            self._models_cache = disc
            self._models_cache_ts = now
        return disc

    def select_live_model(
        self,
        *,
        role: str = "coder",
        requested_model: str | None = None,
        exclude_families: set[str] | None = None,
        force_refresh: bool = False,
        strict_live: bool = False,
    ) -> dict[str, Any]:
        """
        Select an execution model and cross-family reviewer model directly from live CLIProxyAPI /v1/models.
        Falls back to configured static roster only when api_key is absent / gateway offline and strict_live=False.
        """
        disc: dict[str, Any] = {"status": "skipped", "models": []}
        if self.api_key:
            disc = self.get_available_models_cached(force_refresh=force_refresh)

        live_models: list[str] = list(disc.get("models") or [])
        if live_models:
            res = select_model_from_available(
                live_models,
                role=role,
                requested_model=requested_model,
                exclude_families=exclude_families,
            )
            return {
                "gateway": self.gateway_name,
                "base_url": self.base_url,
                "source": "live_proxy",
                **res,
            }

        if strict_live:
            raise ValueError(
                f"Live proxy model discovery failed (status={disc.get('status')}) and strict_live=True."
            )

        fallback_pool = [
            self.settings.adlc_model_planner,
            self.settings.adlc_model_secops,
            self.settings.adlc_model_arbitrator,
            self.settings.adlc_model_code_small,
        ]
        res = select_model_from_available(
            fallback_pool,
            role=role,
            requested_model=requested_model,
            exclude_families=exclude_families,
        )
        return {
            "gateway": self.gateway_name,
            "base_url": self.base_url,
            "source": "configured_fallback",
            **res,
        }

    def route(self, task_kind: str, tokens_in: int = 2000, tokens_out: int = 1000) -> RouteDecision:
        role = self.TASK_TO_ROLE.get(task_kind, "code_small")
        model_id = self.get_model_for_role(role)
        family = infer_model_family(model_id)
        cost = self.estimate_cost(model_id, tokens_in, tokens_out)
        baseline = self.estimate_cost(self.settings.adlc_model_planner, tokens_in, tokens_out)
        savings = round(((baseline - cost) / baseline) * 100.0, 2) if baseline > 0 else 0.0
        gw = self.gateway_name
        mode = f"live_{gw}" if bool(self.api_key) else "mock_dry_run"
        return RouteDecision(
            gateway=gw,
            gateway_base_url=self.base_url,
            task_kind=task_kind,
            role=role,
            model_id=model_id,
            model_family=family,
            mode=mode,
            estimated_cost_usd=cost,
            baseline_reasoning_cost_usd=baseline,
            savings_pct=savings,
        )

    def verify_heterogeneity(self) -> dict[str, Any]:
        roster = {
            "planner": self.settings.adlc_model_planner,
            "secops": self.settings.adlc_model_secops,
            "arbitrator": self.settings.adlc_model_arbitrator,
            "code_small": self.settings.adlc_model_code_small,
        }
        families = {k: infer_model_family(v) for k, v in roster.items()}
        distinct_models = len(set(roster.values()))
        distinct_families = len(set(families.values()))
        return {
            "gateway": self.gateway_name,
            "base_url": self.base_url,
            "roster": roster,
            "families": families,
            "distinct_model_count": distinct_models,
            "distinct_family_count": distinct_families,
            "anti_bias_ready": len({families["planner"], families["secops"], families["arbitrator"]}) >= 3,
        }

    def _post_completion_with_retry(
        self,
        *,
        model_id: str,
        fallback_model_id: str,
        msg_list: list[dict[str, str]],
        max_tokens: int,
        temperature: float,
    ) -> tuple[dict[str, Any], str, int, bool, str | None]:
        """POST /chat/completions with exponential backoff on 429/5xx and final fallback to code_small."""
        active_model = model_id
        fallback_used = False
        retries_used = 0
        last_exc: Exception | None = None

        with httpx.Client(timeout=60.0) as client:
            for attempt in range(1, self.retry_max_attempts + 1):
                if attempt == self.retry_max_attempts and active_model != fallback_model_id and retries_used > 0:
                    active_model = fallback_model_id
                    fallback_used = True
                payload = {
                    "model": active_model,
                    "messages": msg_list,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                }
                try:
                    resp = client.post(
                        f"{self.base_url}/chat/completions",
                        headers=self._auth_headers(),
                        json=payload,
                    )
                    if resp.status_code in self.RETRYABLE_STATUS_CODES and attempt < self.retry_max_attempts:
                        retries_used += 1
                        time.sleep(self.retry_base_delay_sec * (2 ** (attempt - 1)))
                        continue
                    resp.raise_for_status()
                    headers = getattr(resp, "headers", None) or {}
                    trace_id = (
                        headers.get("x-cpa-trace-id")
                        or headers.get("x-request-id")
                        or headers.get("openai-request-id")
                    )
                    return resp.json(), active_model, retries_used, fallback_used, trace_id
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_exc = exc
                    status = getattr(getattr(exc, "response", None), "status_code", None)
                    retryable = isinstance(exc, (httpx.TimeoutException, httpx.TransportError)) or (
                        status in self.RETRYABLE_STATUS_CODES
                    )
                    if not retryable or attempt >= self.retry_max_attempts:
                        raise
                    retries_used += 1
                    time.sleep(self.retry_base_delay_sec * (2 ** (attempt - 1)))

        if last_exc is not None:
            raise last_exc
        raise RuntimeError("LLM completion failed without response")

    def complete_sync(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 800,
        temperature: float = 0.2,
        run_id: str | None = None,
        messages: list[dict[str, str]] | None = None,
        channel: str = "worker",
        model_override: str | None = None,
    ) -> dict[str, Any]:
        gw = self.gateway_name
        model_id = (model_override.strip() if model_override and model_override.strip() else None) or self.get_model_for_role(role)
        fallback_model_id = self.get_model_for_role("code_small")
        cache_prefix_changed, r2_budget_warn = self.check_cache_prefix(run_id, role, system_prompt, channel=channel)
        start = time.monotonic()

        if not self.api_key:
            tokens_in = len(system_prompt.split()) + len(user_prompt.split())
            if messages:
                tokens_in += sum(len(str(m.get("content", "")).split()) for m in messages)
            tokens_out = 24
            return {
                "mode": "mock_dry_run",
                "gateway": gw,
                "model_id": model_id,
                "content": f"[MOCK:{gw}:{role}:{model_id}] Deterministic dry-run response.",
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cached_tokens": 0,
                "cost_usd": self.estimate_cost(
                    model_id,
                    tokens_in,
                    tokens_out,
                    cached_tokens=0,
                    cached_discount_ratio=self.cached_discount_ratio,
                ),
                "latency_ms": round((time.monotonic() - start) * 1000.0, 2),
                "cache_prefix_changed": cache_prefix_changed,
                "r2_token_budget_warning": r2_budget_warn,
                "retries_used": 0,
                "fallback_used": False,
                "cpa_trace_id": None,
            }

        msg_list = (
            [{"role": "system", "content": system_prompt}, *messages]
            if messages
            else [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
        )
        data, used_model, retries_used, fallback_used, cpa_trace_id = self._post_completion_with_retry(
            model_id=model_id,
            fallback_model_id=fallback_model_id,
            msg_list=msg_list,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        usage = data.get("usage", {})
        tin = int(usage.get("prompt_tokens", 0))
        tout = int(usage.get("completion_tokens", 0))
        cached = int((usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0))
        return {
            "mode": f"live_{gw}",
            "gateway": gw,
            "model_id": used_model,
            "content": data["choices"][0]["message"].get("content", ""),
            "tokens_in": tin,
            "tokens_out": tout,
            "cached_tokens": cached,
            "cost_usd": self.estimate_cost(
                used_model,
                tin,
                tout,
                cached_tokens=cached,
                cached_discount_ratio=self.cached_discount_ratio,
            ),
            "latency_ms": round((time.monotonic() - start) * 1000.0, 2),
            "cache_prefix_changed": cache_prefix_changed,
            "r2_token_budget_warning": r2_budget_warn,
            "retries_used": retries_used,
            "fallback_used": fallback_used,
            "cpa_trace_id": cpa_trace_id,
        }

    def supervisor_review(
        self,
        *,
        run_id: str,
        goal: str,
        summary: str,
        has_changes: bool,
        tool_calls: int,
        diff_summary: str = "",
        min_tool_calls: int = 6,
    ) -> dict[str, Any]:
        """
        Lightweight post-wave Supervisor Gate (adapted from ModSmith next-steps-supervisor):
          - Skips with 0 tokens when no files changed and tool_calls < min_tool_calls
          - Uses code_small tier on CLIProxyAPI in isolated 'supervisor' cache channel and fails open
        """
        if not has_changes and tool_calls < min_tool_calls:
            return {
                "skipped": True,
                "reason": "no_material_changes_or_tool_threshold",
                "goal_met": True,
                "corners_cut": [],
                "needs_human_approval": False,
                "next_steps": [],
                "tokens_in": 0,
                "tokens_out": 0,
                "cost_usd": 0.0,
            }

        system_prompt = (
            "You are ADLC Lightweight Supervisor. Inspect the completed turn and reply ONLY with JSON: "
            '{"goal_met": bool, "corners_cut": [str], "needs_human_approval": bool, "next_steps": [str]}.'
        )
        user_prompt = f"Goal: {goal}\nSummary: {summary}\nDiff: {diff_summary or '(none)'}\nTool calls: {tool_calls}"
        res = self.complete_sync(
            role="code_small",
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=300,
            run_id=run_id,
            channel="supervisor",
        )
        parsed: dict[str, Any] = {
            "goal_met": True,
            "corners_cut": [],
            "needs_human_approval": False,
            "next_steps": ["Proceed to Wave 3 read-only SecOps verification"],
        }
        try:
            m = re.search(r"\{.*\}", res.get("content", ""), re.DOTALL)
            if m:
                candidate = json.loads(m.group(0))
                if isinstance(candidate, dict) and "goal_met" in candidate:
                    parsed = {
                        "goal_met": bool(candidate.get("goal_met", True)),
                        "corners_cut": list(candidate.get("corners_cut", [])),
                        "needs_human_approval": bool(candidate.get("needs_human_approval", False)),
                        "next_steps": list(candidate.get("next_steps", [])),
                    }
        except (ValueError, TypeError):
            pass

        return {
            "skipped": False,
            "gateway": res["gateway"],
            "model_id": res["model_id"],
            "mode": res["mode"],
            "tokens_in": res["tokens_in"],
            "tokens_out": res["tokens_out"],
            "cost_usd": res["cost_usd"],
            **parsed,
        }


# Backward-compatible alias preserving all existing imports & test fixtures
NineRouterMaaSGateway = CLIProxyMaaSGateway
