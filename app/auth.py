import hmac
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel

from app.config import Settings, get_settings

ROLE_WORKER = "worker"
ROLE_VERIFIER = "verifier"
ROLE_HUMAN_ADMIN = "human_admin"


class AuthPrincipal(BaseModel):
    """Authenticated caller identity derived strictly from Bearer API keys."""

    role: str
    actor_label: str


class RBACAuthenticator:
    """Constant-time 3-role RBAC Bearer API key verifier (fail-closed if unconfigured)."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def _role_keys(self) -> tuple[tuple[str, str], ...]:
        return (
            (ROLE_HUMAN_ADMIN, self.settings.adlc_admin_api_key),
            (ROLE_WORKER, self.settings.adlc_worker_api_key),
            (ROLE_VERIFIER, self.settings.adlc_verifier_api_key),
        )

    def authenticate_token(self, token: str) -> AuthPrincipal | None:
        cleaned = token.strip()
        if not cleaned:
            return None
        for role, expected in self._role_keys():
            if expected and hmac.compare_digest(cleaned, expected):
                return AuthPrincipal(role=role, actor_label=f"rbac:{role}")
        return None


def extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("authorization") or ""
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=401,
            detail="Missing or malformed Authorization: Bearer <token> header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return parts[1].strip()


def require_roles(*allowed_roles: str) -> Callable[..., AuthPrincipal]:
    """FastAPI dependency enforcing fail-closed RBAC across Control Plane endpoints."""

    allowed = frozenset(allowed_roles)

    def _dependency(
        request: Request,
        settings: Annotated[Settings, Depends(get_settings)],
    ) -> AuthPrincipal:
        token = extract_bearer_token(request)
        authenticator = RBACAuthenticator(settings)
        principal = authenticator.authenticate_token(token)
        if principal is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid or unconfigured ADLC API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if allowed and principal.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{principal.role}' is not permitted for this action (requires one of: {sorted(allowed)})",
            )
        return principal

    return _dependency


def enforce_verifier_readonly(principal: AuthPrincipal, workspace_mode: str) -> None:
    """Prevent verifier role from ever executing writable ('rw') sandbox commands."""
    if principal.role == ROLE_VERIFIER and workspace_mode != "ro":
        raise HTTPException(
            status_code=403,
            detail="Role 'verifier' is strictly limited to workspace_mode='ro' (read-only verification).",
        )
