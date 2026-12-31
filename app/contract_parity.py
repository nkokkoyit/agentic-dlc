"""ADLC 2.2 — 0-Token Backend <-> OpenAPI <-> Frontend Contract Parity Verifier.

Prevents the v2.1.1 drift bug where backend REST endpoints were added without syncing
OpenAPI documentation or frontend UI callers.
"""

from __future__ import annotations

import re
from typing import Any

_FASTAPI_ROUTE_RE = re.compile(
    r"@\w+\.(get|post|put|patch|delete)\(\s*['\"](/api/[^'\"]+)['\"]",
    re.IGNORECASE,
)
_OPENAPI_ENDPOINT_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE)\s+`?(/api/[A-Za-z0-9_/{}\-]+)`?",
    re.IGNORECASE,
)
_JS_API_CALL_RE = re.compile(r"['\"`](/api/[^'\"`\s]+)")


def _normalize_path(path: str) -> str:
    """Normalize FastAPI {param} and JS template ${expr} placeholders while stripping query suffixes."""
    no_query = path.split("?", 1)[0]
    # Strip trailing non-path query interpolation like /api/srs/due${query} or /api/vocab${params...}
    no_query = re.sub(r"(?<!/)\$\{.*$", "", no_query)
    # Replace path segment interpolations like /api/notes/${encodeURIComponent(id)} -> /api/notes/{}
    norm = re.sub(r"/\$\{[^}]+\}", "/{}", no_query)
    norm = re.sub(r"\{[^}]+\}", "{}", norm)
    return norm.rstrip("/")


def check_contract_ui_parity(
    *,
    backend_code: str,
    openapi_markdown: str,
    frontend_js: str,
    ui_optional_paths: set[str] | None = None,
) -> dict[str, Any]:
    """Compare FastAPI /api/* routes against OpenAPI docs and frontend JS API references."""
    optional = {_normalize_path(p) for p in (ui_optional_paths or {"/api/health"})}

    backend_routes: list[tuple[str, str]] = []
    seen_backend: set[tuple[str, str]] = set()
    for method, raw_path in _FASTAPI_ROUTE_RE.findall(backend_code):
        key = (method.upper(), _normalize_path(raw_path))
        if key not in seen_backend:
            seen_backend.add(key)
            backend_routes.append(key)

    doc_routes: set[tuple[str, str]] = {
        (m.upper(), _normalize_path(p)) for m, p in _OPENAPI_ENDPOINT_RE.findall(openapi_markdown)
    }

    js_paths: set[str] = {_normalize_path(p) for p in _JS_API_CALL_RE.findall(frontend_js)}

    missing_in_openapi = [f"{m} {p}" for m, p in backend_routes if (m, p) not in doc_routes]
    backend_path_set = {p for _, p in backend_routes}
    missing_in_frontend = sorted(
        p for p in backend_path_set if p not in optional and p not in js_paths
    )
    orphan_frontend_calls = sorted(
        p for p in js_paths if p not in backend_path_set and not any(bp.startswith(p + "/") for bp in backend_path_set)
    )

    passed = len(missing_in_openapi) == 0 and len(missing_in_frontend) == 0 and len(orphan_frontend_calls) == 0
    return {
        "passed": passed,
        "backend_routes_count": len(backend_routes),
        "documented_routes_count": len(doc_routes),
        "frontend_api_paths_count": len(js_paths),
        "missing_in_openapi": missing_in_openapi,
        "missing_in_frontend": missing_in_frontend,
        "orphan_frontend_calls": orphan_frontend_calls,
        "llm_tokens_used": 0,
    }


_SPEC_FILE_REF_RE = re.compile(
    r"(?:^|[\s`('\"])((?:src|app|tests|alembic|scripts|docs)/[A-Za-z0-9_.\-/]+\.[A-Za-z0-9]+)",
    re.MULTILINE,
)


def check_spec_to_code_drift(
    *,
    spec_markdown: str,
    backend_code: str,
    repo_files: list[str] | None = None,
) -> dict[str, Any]:
    """ADLC 2.4 — 0-Token Spec-to-Code Drift Check comparing docs/designs/*.md against live code & files."""
    spec_routes: set[tuple[str, str]] = {
        (m.upper(), _normalize_path(p)) for m, p in _OPENAPI_ENDPOINT_RE.findall(spec_markdown or "")
    }
    code_routes: set[tuple[str, str]] = {
        (m.upper(), _normalize_path(p)) for m, p in _FASTAPI_ROUTE_RE.findall(backend_code or "")
    }

    missing_routes_in_code = sorted(f"{m} {p}" for m, p in spec_routes if (m, p) not in code_routes)
    undocumented_routes_in_spec = sorted(f"{m} {p}" for m, p in code_routes if (m, p) not in spec_routes)

    spec_files = sorted(set(_SPEC_FILE_REF_RE.findall(spec_markdown or "")))
    normalized_repo_files = {f.lstrip("./") for f in (repo_files or [])}
    missing_files_in_repo = (
        sorted(f for f in spec_files if f not in normalized_repo_files) if repo_files is not None else []
    )

    drift_count = len(missing_routes_in_code) + len(undocumented_routes_in_spec) + len(missing_files_in_repo)
    return {
        "passed": drift_count == 0,
        "drift_count": drift_count,
        "spec_routes_count": len(spec_routes),
        "code_routes_count": len(code_routes),
        "spec_files_count": len(spec_files),
        "missing_routes_in_code": missing_routes_in_code,
        "undocumented_routes_in_spec": undocumented_routes_in_spec,
        "missing_files_in_repo": missing_files_in_repo,
        "llm_tokens_used": 0,
    }

