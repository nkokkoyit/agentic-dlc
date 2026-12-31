from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


def normalize_openai_v1_url(raw_url: str) -> str:
    """Normalize an OpenAI-compatible gateway URL so it ends cleanly with '/v1'."""
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/v1"):
        return cleaned
    return f"{cleaned}/v1"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    adlc_env: str = "sandbox"

    # Redis
    redis_host: str = "redis-eventbus"
    redis_port: int = 6379
    redis_password: str = "adlc_redis_sandbox_pass"

    # Vector Memory Backend: ADLC 2.5 Single-Engine PostgreSQL (default) or legacy ChromaDB
    adlc_vector_backend: str = "postgres"  # postgres | chroma
    adlc_rls_app_role: str = "adlc_app"

    # Legacy ChromaDB (only used when adlc_vector_backend == "chroma")
    chroma_host: str = "chroma-vectordb"
    chroma_port: int = 8000

    # PostgreSQL
    db_uri: str = "postgresql://adlc_admin:adlc_pg_sandbox_pass@postgres-audit:5432/adlc_governance"

    # Docker Socket Proxy
    docker_host: str = "tcp://docker-socket-proxy:2375"
    adlc_sandbox_image: str = "adlc-sandbox-runner:latest"
    adlc_sandbox_network: str = "adlc-sandbox_adlc-sandbox-isolated"
    adlc_workspace_volume: str = "adlc-sandbox_adlc_workspace"
    adlc_workspace_dir: str = "/app/workspace"
    adlc_sandbox_timeout_sec: int = 30
    adlc_sandbox_max_retries: int = 3
    adlc_sandbox_mem_limit: str = "256m"
    adlc_sandbox_cpus: float = 0.5
    adlc_sandbox_pids_limit: int = 128

    # Policy file
    policy_path: str = "/app/policies/adlc_policy.yaml"

    # Control Plane 3-Role RBAC Bearer API Keys (fail-closed if empty)
    adlc_worker_api_key: str = ""
    adlc_verifier_api_key: str = ""
    adlc_admin_api_key: str = ""

    # LLM MaaS Gateway: CLIProxyAPI (primary default) with backward-compatible 9Router fallback
    adlc_llm_gateway: str = "cliproxy"  # cliproxy | 9router
    cliproxy_base_url: str = "http://cliproxy:8317/v1"
    cliproxy_api_key: str = ""

    # Legacy 9Router compatibility fields
    nine_router_base_url: str = "http://nine-router:20128/v1"
    nine_router_api_key: str = ""

    # Heterogeneous 4-Family Model Roster (suppresses collective bias in TeamDecisionEngine)
    adlc_model_planner: str = "claude-sonnet-4-5"
    adlc_model_secops: str = "gemini-2.5-pro"
    adlc_model_arbitrator: str = "o3-mini"
    adlc_model_code_small: str = "qwen-2.5-coder-32b-instruct"

    def resolve_llm_gateway(self) -> tuple[str, str, str]:
        """Resolve active (gateway_name, normalized_v1_base_url, api_key)."""
        pref = self.adlc_llm_gateway.strip().lower()
        if pref == "9router" or (not self.cliproxy_api_key and bool(self.nine_router_api_key)):
            return (
                "9router",
                normalize_openai_v1_url(self.nine_router_base_url),
                self.nine_router_api_key.strip(),
            )
        return (
            "cliproxy",
            normalize_openai_v1_url(self.cliproxy_base_url),
            self.cliproxy_api_key.strip(),
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
