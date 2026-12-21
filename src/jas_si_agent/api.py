"""JAS-SI REST API with authentication, rate limiting, and security logging.

The API evaluates authorization and verifies reported outcomes.
It does not execute actions.

The security event store is injected through FastAPI application state.
Critical operation results are withheld when their audit event cannot
be persisted. Authentication denials remain denials even if logging fails.

General API and customer email abuse limits use separate PostgreSQL-backed shared stores in deployed environments.
"""

from __future__ import annotations

import hashlib
import ipaddress
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Deque, Dict, Literal, Optional
from urllib.parse import urlsplit

from fastapi import (
    Depends,
    FastAPI,
    Query,
    HTTPException,
    Request,
    Response,
    Cookie,
    Header,
    Security,
)
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import APIKeyCookie, APIKeyHeader
from jas_si_agent.github_capability_asgi_tls import ASGITLSClientCertificateMiddleware
from jas_si_agent.github_capability_identity import CertificateWorkloadIdentityRegistry
from pydantic import BaseModel, Field

from jas_si_agent.config import Settings
from jas_si_agent.api_rate_limit import PostgresApiRateLimiter
from jas_si_agent.customer_rate_limit import PostgresCustomerRateLimiter
from jas_si_agent.customer_identity import (
    CustomerIdentityConflict,
    CustomerIdentityError,
    PostgresCustomerIdentityStore,
    normalize_email,
    normalize_organization_name,
)
from jas_si_agent.customer_email import (
    CustomerEmailDeliveryError,
    SmtpCustomerEmailSender,
)
from jas_si_agent.customer_portal import CUSTOMER_PORTAL_HTML
from jas_si_agent.dashboard import DASHBOARD_HTML
from jas_si_agent.demo import DEMO_HTML
from jas_si_agent.live_demo import LIVE_GITHUB_DEMO_HTML
from jas_si_agent.api_key_registry import (
    ALLOWED_SCOPES,
    ApiKeyError,
    PEPPER_VERSION,
    PostgresApiKeyRegistry,
    _digest,
    parse_token,
)
from jas_si_agent.usage_meter import PostgresUsageMeter, UsageQuotaExceeded
from jas_si_agent.agent_task_store import (
    AgentTaskAuditIntegrityError,
    AgentTaskIdempotencyConflict,
    AgentTaskReviewConflict,
    AgentTaskNotFound,
    AgentTaskStoreError,
    PostgresAgentTaskStore,
)
from jas_si_agent.billing_catalog import get_free_monthly_units, get_plan_catalog
from jas_si_agent.sdk import JASSI
from jas_si_agent.postgres_security_event_store import (
    PostgresSecurityEventStore,
)
from jas_si_agent.security_event_store import JsonlSecurityEventStore
from jas_si_agent.security_event_store_interface import SecurityEventStore
from jas_si_agent.verification import ActionReport, VerificationEvidence
from jas_si_agent.verify_router import router as github_verify_router
from jas_si_agent.github_installations import is_valid_github_repository
from jas_si_agent.github_webhooks import (
    GitHubWebhookError,
    parse_verified_github_webhook,
    verify_github_webhook_signature,
)
from jas_si_agent.github_oauth_service import (
    GitHubOAuthService,
    GitHubOAuthServiceError,
    GitHubInstallationClaimConflictError,
    PostgresGitHubOAuthAttemptStore,
    PostgresGitHubInstallationClaimStore,
)
from jas_si_agent.github_oauth_crypto import GitHubOAuthVerifierCipher
from jas_si_agent.github_oauth_provider import (
    GitHubOAuthProvider,
    GitHubOAuthProviderError,
)
from jas_si_agent.github_installation_ownership import (
    GitHubInstallationOwnershipError,
    GitHubUserInstallationAccessVerifier,
)

from jas_si_agent.github_webhook_inbox import (
    GitHubWebhookInboxError,
    PostgresGitHubWebhookInbox,
)


settings = Settings.from_env()

app = FastAPI(
    title=settings.service_name,
    version="0.1.0",
    description=(
        "Evaluates authorization and verifies reported outcomes; it does not synchronously execute actions. "
        "Agent task requests are persisted only when the gated submission path is enabled; separately "
        "authorized workers own execution. Persistence is not proof of execution or success. "
        "Protected API-key endpoints require X-API-Key. Browser customer endpoints use a "
        "tenant-bound customer session cookie and CSRF protection for state-changing operations. "
        "Versioned API routes have a shared sliding-window rate limit."
    ),
)

# Capability deployments trust workload identity only from the ASGI TLS extension.
app.add_middleware(ASGITLSClientCertificateMiddleware)

if isinstance(
    settings.github_capability_workload_identities,
    CertificateWorkloadIdentityRegistry,
):
    app.state.github_capability_identity_registry = (
        settings.github_capability_workload_identities
    )

api_key_header = APIKeyHeader(
    name="X-API-Key",
    scheme_name="ApiKeyAuth",
    description="Provide the configured JAS-SI API key.",
    auto_error=False,
)

customer_session_auth = APIKeyCookie(
    name="jassi_customer_session",
    scheme_name="CustomerSessionAuth",
    description="Browser customer session issued after consuming a one-time sign-in link.",
    auto_error=False,
)


def _document_customer_csrf(
    csrf_cookie: Optional[str] = Cookie(default=None, alias="jassi_customer_csrf"),
    csrf_header: Optional[str] = Header(default=None, alias="X-JAS-SI-CSRF"),
) -> None:
    """Expose the CSRF double-submit contract in OpenAPI; routes validate it themselves."""
    return None

# Deliberately no action executor is registered.
_sdk = JASSI()

# Default backend. Tests and deployments can replace this through app.state.
app.state.security_event_store = JsonlSecurityEventStore(
    settings.security_event_log_path
)
# Task submissions remain fail-closed until a Worker host is independently ready.
app.state.agent_task_submission_enabled = False
app.state.startup_ready = False


@app.on_event("startup")
def initialize_security_event_store() -> None:
    """Require verified PostgreSQL audit and API-key registries in deployed environments."""

    if settings.environment not in {"preview", "production"}:
        app.state.startup_ready = True
        return

    if not settings.api_enabled:
        raise RuntimeError("Preview/production requires API enabled")
    if not settings.api_key_pepper:
        raise RuntimeError("Preview/production requires JAS_SI_API_KEY_PEPPER")
    if not settings.database_url:
        raise RuntimeError("Preview/production requires JAS_SI_DATABASE_URL")
    if not settings.api_rate_limit_pepper:
        raise RuntimeError("Preview/production requires JAS_SI_API_RATE_LIMIT_PEPPER")

    store = PostgresSecurityEventStore(settings.database_url)
    try:
        result = store.verify_integrity()
    except Exception as exc:
        raise RuntimeError(
            "PostgreSQL audit integrity verification failed; startup denied"
        ) from exc

    if result.get("valid") is not True:
        raise RuntimeError(
            "PostgreSQL audit chain is not valid; startup denied"
        )

    try:
        registry = PostgresApiKeyRegistry(
            settings.database_url,
            settings.api_key_pepper,
        )
        if not registry.verify_schema():
            raise RuntimeError("API key registry schema is not installed")
        if not registry.verify_api_key_auth_boundary():
            raise RuntimeError("API key authentication security boundary is not ready")
        if not registry.verify_audit_writer_boundary():
            raise RuntimeError("PostgreSQL audit writer boundary is not ready")
    except Exception as exc:
        raise RuntimeError(
            "API key registry readiness check failed; startup denied"
        ) from exc

    # Metering is prepared without running a migration at startup. All API-key
    # usage routines must already exist and pass their independent readiness gate.
    try:
        usage_meter = PostgresUsageMeter(settings.database_url)
        if not usage_meter.verify_api_key_usage_routines():
            raise RuntimeError("API-key usage database routines are not ready")
    except Exception as exc:
        raise RuntimeError(
            "API-key usage readiness check failed; startup denied"
        ) from exc
    try:
        api_rate_limiter = PostgresApiRateLimiter(
            settings.database_url,
            settings.api_rate_limit_pepper,
        )
        if not api_rate_limiter.verify_schema():
            raise RuntimeError("Shared API rate-limit database boundary is not ready")
    except Exception as exc:
        raise RuntimeError(
            "Shared API rate-limit readiness check failed; startup denied"
        ) from exc

    # Task submission remains closed unless the explicit one-time gate is
    # enabled in a Preview deployment and its database-owned boundary verifies.
    app.state.agent_task_submission_enabled = False
    if settings.agent_task_one_time_gate_enabled:
        if settings.environment != "preview":
            raise RuntimeError(
                "One-time agent task gate may only be enabled in Preview"
            )
        try:
            gated_task_store = PostgresAgentTaskStore(
                settings.database_url,
                one_time_gate=True,
            )
            if gated_task_store.verify_schema() is not True:
                raise RuntimeError("One-time agent task gate database boundary is not ready")
        except Exception as exc:
            raise RuntimeError(
                "One-time agent task gate readiness check failed; startup denied"
            ) from exc
        app.state.agent_task_store = gated_task_store
        app.state.agent_task_submission_enabled = True

    app.state.security_event_store = store
    app.state.usage_meter = usage_meter
    app.state.api_rate_limiter = api_rate_limiter
    app.state.startup_ready = True

def get_security_event_store(request: Request) -> SecurityEventStore:
    """Return the storage backend configured for this application."""
    store = getattr(request.app.state, "security_event_store", None)

    if store is None:
        raise HTTPException(
            status_code=503,
            detail="Security event storage is not configured",
        )

    return store


# Sliding-window timestamps, keyed by client IP.
_rate_limit_buckets: Dict[str, Deque[float]] = defaultdict(deque)
_rate_limit_lock = threading.Lock()

# Customer email rate limits are stored in PostgreSQL so limits are shared
# across serverless instances. Raw client IP addresses are never persisted.
_CUSTOMER_EMAIL_LIMIT = 5
_CUSTOMER_EMAIL_WINDOW_SECONDS = 15 * 60


def _get_customer_rate_limiter(request: Request) -> PostgresCustomerRateLimiter:
    limiter = getattr(request.app.state, "customer_rate_limiter", None)
    if limiter is not None:
        return limiter
    if not settings.customer_database_url or not settings.customer_token_pepper:
        raise HTTPException(
            status_code=503,
            detail="Customer abuse protection is not configured",
        )
    try:
        limiter = PostgresCustomerRateLimiter(
            settings.customer_database_url,
            settings.customer_token_pepper,
        )
        if not limiter.verify_schema():
            raise RuntimeError("Customer rate-limit schema is not installed")
        request.app.state.customer_rate_limiter = limiter
        return limiter
    except Exception as exc:
        _log_customer_rate_limit_failure(request, "initialization", exc)
        raise HTTPException(
            status_code=503,
            detail="Customer abuse protection is temporarily unavailable",
        ) from None


def _get_api_rate_limiter(request: Request):
    limiter = getattr(request.app.state, "api_rate_limiter", None)
    if limiter is not None:
        return limiter
    if settings.database_url and settings.api_rate_limit_pepper:
        try:
            limiter = PostgresApiRateLimiter(
                settings.database_url, settings.api_rate_limit_pepper
            )
            if not limiter.verify_schema():
                raise RuntimeError("Shared API rate-limit schema is not ready")
            request.app.state.api_rate_limiter = limiter
            return limiter
        except Exception:
            raise HTTPException(
                status_code=503,
                detail="Shared API rate limiting is temporarily unavailable",
            ) from None
    if settings.environment in {"preview", "production"}:
        raise HTTPException(
            status_code=503,
            detail="Shared API rate limiting is not configured",
        )
    return None


def _api_client_ip(request: Request) -> str:
    # Vercel overwrites these edge-provided headers. Never trust a client-
    # supplied X-Forwarded-For chain in deployed environments.
    forwarded = request.headers.get("x-vercel-forwarded-for")
    if not forwarded:
        forwarded = request.headers.get("x-forwarded-for")
    candidate = forwarded.split(",", 1)[0].strip() if forwarded else ""
    if not candidate:
        if settings.environment in {"preview", "production"}:
            raise HTTPException(
                status_code=503,
                detail="Trusted API client address is unavailable",
            )
        if request.client is not None:
            candidate = request.client.host
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        # Starlette's TestClient uses the non-IP peer name "testclient".
        # Normalize that test-only transport identity to loopback.
        if settings.environment == "test" and candidate == "testclient":
            return "127.0.0.1"
        raise HTTPException(
            status_code=503,
            detail="API client address could not be verified",
        ) from None


def _customer_client_ip(request: Request) -> str:
    # Prefer Vercel's preserved client address. Fall back only to the
    # x-forwarded-for header overwritten by Vercel's trusted edge.
    # Never trust request.client in preview/production: it may be an
    # internal runtime peer rather than the public caller.
    forwarded = request.headers.get("x-vercel-forwarded-for")
    if not forwarded:
        forwarded = request.headers.get("x-forwarded-for")
    candidate = forwarded.split(",", 1)[0].strip() if forwarded else ""
    if not candidate:
        if settings.environment in {"preview", "production"}:
            raise HTTPException(
                status_code=503,
                detail="Trusted customer client address is unavailable",
            )
        if request.client is not None:
            candidate = request.client.host
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        raise HTTPException(
            status_code=503,
            detail="Customer client address could not be verified",
        ) from None

def _enforce_customer_email_rate_limit(request: Request) -> None:
    limiter = _get_customer_rate_limiter(request)
    try:
        client_ip = _customer_client_ip(request)
    except HTTPException as exc:
        _log_customer_rate_limit_failure(request, "client_ip", exc)
        raise

    try:
        allowed, retry_after = limiter.check(
            client_ip,
            limit=_CUSTOMER_EMAIL_LIMIT,
            window_seconds=_CUSTOMER_EMAIL_WINDOW_SECONDS,
        )
    except Exception as exc:
        # Fail closed: an unavailable shared limiter must not silently
        # downgrade public email endpoints to process-local protection.
        _log_customer_rate_limit_failure(request, "decision", exc)
        raise HTTPException(
            status_code=503,
            detail="Customer abuse protection is temporarily unavailable",
        ) from None
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Too many customer email requests. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

# Dependency-free JSON logging. Do not log secrets or request bodies.
logger = logging.getLogger("jas_si.security")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)


def _log_customer_rate_limit_failure(
    request: Request,
    phase: Literal["initialization", "client_ip", "decision"],
    exc: Exception,
) -> None:
    """Emit phase-only diagnostics without request data or exception messages."""
    payload = {
        "event_type": "customer_rate_limit_failure",
        "phase": phase,
        "exception_type": type(exc).__name__,
    }
    # Expose only PostgreSQL's five-character SQLSTATE and exception class.
    # Never log exception text, connection details, parameters, or request data.
    cause = exc.__cause__ or exc.__context__
    for _ in range(4):
        if cause is None:
            break
        cause_type = type(cause).__name__
        if cause_type:
            payload["cause_type"] = cause_type
        sqlstate = getattr(cause, "sqlstate", None)
        if isinstance(sqlstate, str) and re.fullmatch(r"[0-9A-Z]{5}", sqlstate):
            payload["database_sqlstate"] = sqlstate
            break
        cause = cause.__cause__ or cause.__context__
    try:
        logger.error(
            json.dumps(payload, separators=(",", ":"), sort_keys=True)
        )
    except Exception:
        # Diagnostics must never change the fail-closed request outcome.
        pass


def _log_security_event(
    event_type: str,
    request: Optional[Request] = None,
    event_store: Optional[SecurityEventStore] = None,
    **details,
) -> bool:
    """Persist a sanitized event and return whether persistence succeeded.

    Stdout logging is supplementary. A successful stdout write is never
    treated as proof that the durable event store accepted the event.
    """
    try:
        payload = dict(details)

        # Reserved fields cannot be overridden by caller-supplied details.
        payload["timestamp"] = datetime.now(timezone.utc).isoformat()
        payload["event_type"] = event_type

        if request is not None:
            for state_field in ("tenant_id", "api_key_id"):
                state_value = getattr(request.state, state_field, None)
                if state_value is not None:
                    payload[state_field] = state_value
            payload["request_id"] = getattr(
                request.state,
                "request_id",
                "unknown",
            )
            payload["method"] = request.method
            payload["endpoint"] = request.url.path

        if event_store is None and request is not None:
            event_store = getattr(
                request.app.state,
                "security_event_store",
                None,
            )

        if event_store is None:
            persisted = False
        else:
            try:
                event_store.append(payload)
                persisted = True
            except Exception:
                persisted = False

        if not persisted:
            failure_payload = {
                "event_type": "security_event_persistence_failure",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": payload.get("request_id", "unknown"),
            }
            try:
                logger.error(
                    json.dumps(
                        failure_payload,
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                )
            except Exception:
                pass

        # Stdout is useful for diagnostics but is not the audit record.
        try:
            logger.info(
                json.dumps(
                    payload,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            )
        except Exception:
            pass

        return persisted

    except Exception:
        # A logging failure must never bypass an authentication denial.
        return False


class AuthorizeRequest(BaseModel):
    action_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=1024)


class VerifyRequest(BaseModel):
    """Caller-submitted claims; evidence provenance is server-controlled."""

    class Config:
        extra = "forbid"

    action_id: str = Field(min_length=1, max_length=128)
    claimed_success: bool
    observed_state: Optional[str] = Field(
        default=None,
        max_length=256,
    )
    evidence_ref: Optional[str] = Field(
        default=None,
        max_length=2048,
    )


class AgentTaskHumanReviewRequest(BaseModel):
    """A constrained human-review disposition; never a success assertion."""

    class Config:
        extra = "forbid"

    decision: Literal["request_more_evidence", "close_unverified"]
    reason_code: str = Field(min_length=1, max_length=64)


class AgentTaskCreateRequest(BaseModel):
    """Bounded, client-submitted task input; task execution is worker-owned."""

    class Config:
        extra = "forbid"

    task_type: str = Field(min_length=1, max_length=64)
    input_payload: dict = Field(
        default_factory=dict,
        description=(
            "JSON object bounded to 64 KiB by the durable store. For "
            "github.read_repository, exactly repository (owner/name), commit_sha "
            "(full lowercase 40-character immutable SHA), and paths (1-10 unique "
            "safe relative paths, each at most 500 characters) are accepted. "
            "Invalid values are rejected with HTTP 422 before persistence."
        ),
    )
    max_attempts: int = Field(default=3, ge=1, le=10)


class AgentTaskResponse(BaseModel):
    """Tenant-scoped persisted task with explicit verification/review state."""

    task_id: uuid.UUID
    task_type: str
    status: Literal[
        "queued", "running", "cancel_requested", "awaiting_verification",
        "human_review_required", "closed_unverified", "succeeded", "failed", "cancelled",
    ]
    input_payload: dict
    result_payload: Optional[dict]
    error_code: Optional[str]
    attempt_count: int
    max_attempts: int
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime]
    verification_status: Literal["NOT_VERIFIED", "INCONCLUSIVE"]
    review_required: bool
    verification_reason_code: Optional[str]


class AgentTaskSubmissionResponse(BaseModel):
    task: AgentTaskResponse
    created: bool
    execution_status: Literal["persisted_pending_worker"]
    note: str


class AgentTaskGetResponse(BaseModel):
    task: AgentTaskResponse
    verification_status: Literal["NOT_VERIFIED", "INCONCLUSIVE"]
    note: str


class AgentTaskCancelResponse(BaseModel):
    task_id: uuid.UUID
    cancellation_requested: bool


class ReadinessResponse(BaseModel):
    component: Literal["api"]
    status: Literal["ready", "not_ready"]
    agent_runtime: Literal["not_verified"]


_GITHUB_REPOSITORY_READ_TASK = "github.read_repository"
_GITHUB_COMMIT_SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
_GITHUB_REPOSITORY_READ_FIELDS = {"repository", "commit_sha", "paths"}


def _validate_agent_task_input(payload: AgentTaskCreateRequest) -> None:
    """Enforce a bounded immutable-input contract for GitHub repository reads.

    Other host-defined task types retain their existing input contract. The
    GitHub read handler receives only an owner/repository, immutable full
    commit SHA, and a small set of safe relative file paths.
    """
    if payload.task_type != _GITHUB_REPOSITORY_READ_TASK:
        return

    data = payload.input_payload
    if set(data) != _GITHUB_REPOSITORY_READ_FIELDS:
        raise HTTPException(
            status_code=422,
            detail="GitHub repository read input requires repository, commit_sha, and paths only",
        )

    repository = data.get("repository")
    commit_sha = data.get("commit_sha")
    paths = data.get("paths")

    if not isinstance(repository, str) or not is_valid_github_repository(repository):
        raise HTTPException(status_code=422, detail="Invalid GitHub repository identifier")
    if not isinstance(commit_sha, str) or not _GITHUB_COMMIT_SHA_PATTERN.fullmatch(commit_sha):
        raise HTTPException(status_code=422, detail="A full lowercase 40-character commit SHA is required")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 10:
        raise HTTPException(status_code=422, detail="Between 1 and 10 repository file paths are required")
    if any(
        not isinstance(path, str)
        or not path
        or len(path) > 500
        or path.startswith("/")
        or "\\" in path
        or "\x00" in path
        or any(part in ("", ".", "..") for part in path.split("/"))
        for path in paths
    ):
        raise HTTPException(status_code=422, detail="Invalid repository file path")
    if len(set(paths)) != len(paths):
        raise HTTPException(status_code=422, detail="Duplicate repository file paths are not allowed")






def _rate_limit_decision(client_ip: str):
    """Return allowed, remaining, and retry-after seconds."""
    now = time.monotonic()
    limit = settings.rate_limit_requests
    window = settings.rate_limit_window_seconds

    with _rate_limit_lock:
        bucket = _rate_limit_buckets[client_ip]

        while bucket and now - bucket[0] >= window:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(
                1,
                ceil(window - (now - bucket[0])),
            )
            return False, 0, retry_after

        bucket.append(now)
        remaining = max(0, limit - len(bucket))
        return True, remaining, 0


@app.middleware("http")
async def security_and_rate_limit_middleware(
    request: Request,
    call_next,
):
    """Add a server-generated request ID, security headers, and rate limits."""
    request.state.request_id = uuid.uuid4().hex

    # CORS preflight is not an API operation: answer the exact approved
    # Hoppscotch origin before shared API rate limiting or authentication.
    # The subsequent POST still passes through all normal security controls.
    if (
        request.method == "OPTIONS"
        and request.url.path == "/v1/agent/tasks"
        and request.headers.get("origin") == "https://hoppscotch.io"
        and request.headers.get("access-control-request-method", "").upper() == "POST"
    ):
        requested_headers = {
            item.strip().lower()
            for item in request.headers.get("access-control-request-headers", "").split(",")
            if item.strip()
        }
        allowed_headers = {"x-api-key", "content-type", "idempotency-key"}
        if requested_headers.issubset(allowed_headers):
            response = Response(status_code=204)
            response.headers["Access-Control-Allow-Origin"] = "https://hoppscotch.io"
            response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = (
                "X-API-Key, Content-Type, Idempotency-Key"
            )
            response.headers["Access-Control-Max-Age"] = "600"
            response.headers["Vary"] = "Origin"
            response.headers["X-Request-ID"] = request.state.request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = (
                "camera=(), microphone=(), geolocation=()"
            )
            return response

    # Apply a shared ingress limit to every versioned API route. Customer
    # email endpoints additionally retain their stricter, separate abuse limiter.
    if request.url.path.startswith("/v1/"):
        response = None
        try:
            client_ip = _api_client_ip(request)
            shared_limiter = _get_api_rate_limiter(request)
            if shared_limiter is None:
                allowed, remaining, retry_after = _rate_limit_decision(client_ip)
            else:
                allowed, remaining, retry_after = shared_limiter.check(
                    client_ip,
                    limit=settings.rate_limit_requests,
                    window_seconds=settings.rate_limit_window_seconds,
                )
        except HTTPException as exc:
            response = JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers=exc.headers,
            )
            shared_limiter = None
            allowed, remaining, retry_after = False, 0, 0
        except Exception:
            # Never silently downgrade a configured/deployed shared limiter.
            response = JSONResponse(
                status_code=503,
                content={"detail": "Shared API rate limiting is temporarily unavailable"},
            )
            shared_limiter = None
            allowed, remaining, retry_after = False, 0, 0
        idempotency_key = request.headers.get("Idempotency-Key")
        metered_paths = {
            "/v1/authorize": "authorization.evaluate",
            "/v1/verify": "outcome.submit",
            "/v1/github/evidence": "github.evidence.verify",
            "/v1/github/actions/evidence": "github.evidence.verify",
            "/v1/agent/tasks": "agent.task.submit",
        }
        operation = metered_paths.get(request.url.path)
        meter = getattr(request.app.state, "usage_meter", None)

        if response is not None and response.status_code == 503:
            pass
        elif not allowed:
            _log_security_event(
                "rate_limit_exceeded",
                request,
                status_code=429,
                reason_code="rate_limit_exceeded",
                retry_after_seconds=retry_after,
            )
            response = JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again later."},
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(settings.rate_limit_requests),
                    "X-RateLimit-Remaining": "0",
                },
            )
        elif (
            operation is not None
            and idempotency_key is not None
            and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", idempotency_key) is None
        ):
            response = JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        "Idempotency-Key must be 1-128 characters using "
                        "letters, numbers, dot, underscore, colon, or hyphen"
                    )
                },
            )
            response.headers["X-RateLimit-Limit"] = str(settings.rate_limit_requests)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        else:
            if operation is not None:
                request_body = await request.body()
                request.state.request_fingerprint = hashlib.sha256(request_body).hexdigest()

                # Replay the body for FastAPI after calculating its digest.
                body_sent = False

                async def receive_body():
                    nonlocal body_sent
                    if body_sent:
                        return {"type": "http.request", "body": b"", "more_body": False}
                    body_sent = True
                    return {"type": "http.request", "body": request_body, "more_body": False}

                request._receive = receive_body
            response = await call_next(request)
            event = getattr(request.state, "usage_event", None)
            if event is not None:
                response.headers["X-JAS-SI-Usage-Event-ID"] = event["event_id"]
                response.headers["X-JAS-SI-Quota-Limit"] = str(event["monthly_limit"])
                response.headers["X-JAS-SI-Quota-Used"] = str(event["used_units"])
                response.headers["X-JAS-SI-Quota-Remaining"] = str(event["remaining_units"])
                response.headers["X-JAS-SI-Quota-Resets-At"] = event["resets_at"]
                if event.get("replayed"):
                    response.headers["X-JAS-SI-Usage-Replayed"] = "true"
            response.headers["X-RateLimit-Limit"] = str(
                settings.rate_limit_requests
            )
            response.headers["X-RateLimit-Remaining"] = str(remaining)
    else:
        response = await call_next(request)

    # Expose CORS only for the task-submission endpoint. The POST request
    # still traverses shared rate limiting, authentication, authorization,
    # quota checks, and the normal handler before this response header is added.
    if (
        request.method == "POST"
        and request.url.path == "/v1/agent/tasks"
        and request.headers.get("origin") == "https://hoppscotch.io"
    ):
        response.headers["Access-Control-Allow-Origin"] = "https://hoppscotch.io"
        response.headers["Vary"] = "Origin"

    response.headers["X-Request-ID"] = request.state.request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    return response


def _require_enabled(request: Request) -> None:
    if not settings.api_enabled:
        _log_security_event(
            "configuration_error",
            request,
            status_code=503,
            reason_code="api_disabled",
        )
        raise HTTPException(
            status_code=503,
            detail="JAS-SI API is disabled by configuration",
        )


def _record_usage_for_authenticated_tenant(request: Request) -> None:
    """Atomically reserve one monthly Free-plan unit before executing the API handler."""
    operations = {
        "/v1/authorize": "authorization.evaluate",
        "/v1/verify": "outcome.submit",
        "/v1/github/evidence": "github.evidence.verify",
        "/v1/github/actions/evidence": "github.evidence.verify",
        "/v1/agent/tasks": "agent.task.submit",
    }
    operation = operations.get(request.url.path)
    tenant_id = getattr(request.state, "tenant_id", None)
    api_key_id = getattr(request.state, "api_key_id", None)
    if operation is None or not tenant_id or not api_key_id:
        return
    candidate_digest = getattr(request.state, "api_key_candidate_digest", None)
    required_scope = {
        "authorization.evaluate": "authorization:check",
        "outcome.submit": "outcomes:submit",
        "github.evidence.verify": "github:evidence:verify",
        "github.actions.evidence": "github:evidence:verify",
        "agent.task.submit": "agent:tasks:write",
    }[operation]
    meter = getattr(request.app.state, "usage_meter", None)
    fingerprint = getattr(request.state, "request_fingerprint", None)
    if meter is None or fingerprint is None:
        _log_security_event("usage_quota_unavailable", request, reason_code="durable_quota_meter_not_ready")
        raise HTTPException(status_code=503, detail="Usage quota service is not ready; request denied")
    try:
        request.state.usage_event = meter.record_authenticated(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            required_scope=required_scope,
            request_id=request.state.request_id,
            idempotency_key=request.headers.get("Idempotency-Key") or request.state.request_id,
            operation=operation,
            request_fingerprint=fingerprint,
            monthly_limit=get_free_monthly_units(),
        )
    except UsageQuotaExceeded as exc:
        retry_after = max(1, int((exc.resets_at - datetime.now(timezone.utc)).total_seconds() + 0.999))
        _log_security_event(
            "usage_quota_exceeded", request, reason_code="free_monthly_quota_exhausted",
            monthly_limit=exc.monthly_limit, used_units=exc.used_units,
        )
        raise HTTPException(
            status_code=429,
            detail={
                "code": "monthly_quota_exceeded",
                "message": "The Free monthly API quota has been exhausted",
                "monthly_limit": exc.monthly_limit,
                "used_units": exc.used_units,
                "resets_at": exc.resets_at.isoformat(),
            },
            headers={
                "Retry-After": str(retry_after),
                "X-JAS-SI-Quota-Limit": str(exc.monthly_limit),
                "X-JAS-SI-Quota-Used": str(exc.used_units),
                "X-JAS-SI-Quota-Remaining": "0",
                "X-JAS-SI-Quota-Resets-At": exc.resets_at.isoformat(),
            },
        ) from None
    except Exception:
        _log_security_event("usage_metering_failure", request, reason_code="usage_event_not_persisted")
        raise HTTPException(status_code=503, detail="Usage quota could not be durably recorded; request denied") from None


def _require_api_key(
    request: Request,
    x_api_key: Optional[str] = Security(api_key_header),
    event_store: SecurityEventStore = Depends(get_security_event_store),
) -> None:
    """Use tenant-scoped registry keys in preview/production; static key only in dev/test."""
    _require_enabled(request)

    if settings.environment in {"preview", "production"}:
        if not x_api_key:
            _log_security_event(
                "authentication_failure",
                request,
                event_store,
                status_code=401,
                reason_code="missing_api_key",
            )
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        if not settings.database_url or not settings.api_key_pepper:
            _log_security_event(
                "configuration_error",
                request,
                event_store,
                status_code=503,
                reason_code="api_key_registry_not_configured",
            )
            raise HTTPException(
                status_code=503,
                detail="API key registry is not configured",
            )

        try:
            registry = PostgresApiKeyRegistry(
                settings.database_url,
                settings.api_key_pepper,
            )
            authenticated = registry.authenticate(x_api_key)
        except Exception:
            _log_security_event(
                "authentication_registry_error",
                request,
                event_store,
                status_code=503,
                reason_code="api_key_registry_unavailable",
            )
            raise HTTPException(
                status_code=503,
                detail="API key registry is temporarily unavailable",
            ) from None

        if authenticated is None:
            _log_security_event(
                "authentication_failure",
                request,
                event_store,
                status_code=401,
                reason_code="invalid_or_inactive_api_key",
            )
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        required_scopes = {
            "/v1/authorize": "authorization:check",
            "/v1/verify": "outcomes:submit",
            "/v1/github/evidence": "github:evidence:verify",
            "/v1/github/actions/evidence": "github:evidence:verify",
            "/v1/usage": "usage:read",
            "/v1/usage/events": "usage:read",
            "/v1/agent/tasks": "agent:tasks:write",
        }
        if request.url.path.startswith("/v1/agent/tasks/"):
            required_scope = (
                "agent:tasks:write" if request.method == "POST" else "agent:tasks:read"
            )
        else:
            required_scope = required_scopes.get(request.url.path)
        if required_scope and required_scope not in authenticated.scopes:
            _log_security_event(
                "authorization_scope_denied",
                request,
                event_store,
                status_code=403,
                tenant_id=str(authenticated.tenant_id),
                key_id=str(authenticated.key_id),
                required_scope=required_scope,
            )
            raise HTTPException(
                status_code=403,
                detail="API key is not permitted to perform this operation",
            )

        request.state.tenant_id = str(authenticated.tenant_id)
        request.state.api_key_id = str(authenticated.key_id)
        request.state.api_key_scopes = sorted(authenticated.scopes)
        # Keep only the peppered digest in this request context; never retain the raw token.
        request.state.api_key_candidate_digest = authenticated.candidate_digest
        request.state.api_key_required_scope = required_scope
        if (
            request.url.path == "/v1/agent/tasks"
            and request.method == "POST"
            and getattr(request.app.state, "agent_task_submission_enabled", False) is not True
        ):
            raise HTTPException(
                status_code=503,
                detail="Agent task execution is not currently available",
            )
        _record_usage_for_authenticated_tenant(request)
        return

    configured_key = settings.api_key
    if not configured_key:
        _log_security_event(
            "configuration_error",
            request,
            event_store,
            status_code=503,
            reason_code="api_key_not_configured",
        )
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured",
        )

    if not x_api_key or not hmac.compare_digest(
        x_api_key.encode("utf-8"),
        configured_key.encode("utf-8"),
    ):
        _log_security_event(
            "authentication_failure",
            request,
            event_store,
            status_code=401,
            reason_code="invalid_api_key" if x_api_key else "missing_api_key",
        )
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )



class CustomerRegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    organization_name: str = Field(min_length=1, max_length=160)


class CustomerEmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class CustomerTokenRequest(BaseModel):
    token: str = Field(min_length=32, max_length=128)


class GitHubOAuthStartRequest(BaseModel):
    installation_id: int = Field(gt=0)


class GitHubOAuthCallbackRequest(BaseModel):
    state: str = Field(min_length=32, max_length=128)
    code: str = Field(min_length=1, max_length=512)


class CustomerApiKeyCreateRequest(BaseModel):
    key_name: str = Field(min_length=1, max_length=120)
    scopes: list[Literal[
        "authorization:check",
        "outcomes:submit",
        "github:evidence:verify",
        "usage:read",
        "agent:tasks:read",
        "agent:tasks:write",
    ]] = Field(min_length=1, max_length=6)
    expires_in_days: int = Field(default=90, ge=1, le=365)


def _get_customer_identity_store(request: Request) -> PostgresCustomerIdentityStore:
    store = getattr(request.app.state, "customer_identity_store", None)
    if store is not None:
        return store
    if not settings.customer_database_url or not settings.customer_token_pepper:
        raise HTTPException(
            status_code=503,
            detail="Customer identity is not configured",
        )
    try:
        store = PostgresCustomerIdentityStore(
            settings.customer_database_url,
            settings.customer_token_pepper,
        )
        if not store.verify_schema():
            raise RuntimeError("Customer identity schema is not installed")
        if not store.verify_security_boundary():
            raise RuntimeError("Customer identity database privileges are not isolated")
        request.app.state.customer_identity_store = store
        return store
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer identity service is temporarily unavailable",
        ) from None



def _get_customer_usage_identity_store(request: Request) -> PostgresCustomerIdentityStore:
    store = _get_customer_identity_store(request)
    # Bind the cached verification to the exact store instance. A process-wide
    # boolean can outlive a DSN/store change and must never authorize a new store.
    if getattr(request.app.state, "customer_usage_read_boundary_store", None) is store:
        return store
    try:
        if store.verify_usage_read_boundary() is not True:
            raise RuntimeError("Customer usage database boundary is not installed")
        request.app.state.customer_usage_read_boundary_store = store
        return store
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer usage service is temporarily unavailable",
        ) from None

def _get_customer_api_key_registry() -> PostgresApiKeyRegistry:
    if not settings.customer_api_key_database_url or not settings.api_key_pepper or not settings.customer_token_pepper:
        raise HTTPException(
            status_code=503,
            detail="Customer API key management is not configured",
        )
    try:
        registry = PostgresApiKeyRegistry(
            settings.customer_api_key_database_url,
            settings.api_key_pepper,
            customer_session_pepper=settings.customer_token_pepper,
        )
        return registry
    except ApiKeyError:
        raise HTTPException(
            status_code=503,
            detail="Customer API key management is unavailable",
        ) from None
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer API key management is temporarily unavailable",
        ) from None


def _require_customer_session(request: Request):
    session_token = request.cookies.get("jassi_customer_session")
    if not session_token:
        raise HTTPException(status_code=401, detail="Customer session is required")
    store = _get_customer_identity_store(request)
    try:
        account = store.authenticate_session(session_token)
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer session service is unavailable",
        ) from None
    if account is None:
        raise HTTPException(status_code=401, detail="Customer session is invalid or expired")
    if account.status != "active":
        raise HTTPException(status_code=403, detail="Customer account is not active")
    request.state.tenant_id = str(account.tenant_id)
    request.state.customer_account_id = str(account.account_id)
    return account


def _require_customer_csrf(request: Request) -> None:
    cookie = request.cookies.get("jassi_customer_csrf")
    header = request.headers.get("X-JAS-SI-CSRF")
    if not cookie or not header or not hmac.compare_digest(cookie, header):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def _get_customer_email_sender() -> SmtpCustomerEmailSender:
    if not settings.customer_smtp_host or not settings.customer_smtp_sender:
        raise HTTPException(
            status_code=503,
            detail="Customer email delivery is not configured",
        )
    try:
        return SmtpCustomerEmailSender(
            host=settings.customer_smtp_host,
            port=settings.customer_smtp_port,
            username=settings.customer_smtp_username,
            password=settings.customer_smtp_password,
            sender=settings.customer_smtp_sender,
            public_base_url=settings.customer_public_base_url,
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer email delivery is not configured correctly",
        ) from None


def _customer_account_response(account) -> dict:
    return {
        "account_id": str(account.account_id),
        "email": account.email,
        "organization_name": account.organization_name,
        "status": account.status,
    }


def _send_customer_link_safely(
    request: Request,
    sender: SmtpCustomerEmailSender,
    link,
) -> None:
    try:
        sender.send_link(
            recipient=link.email,
            purpose=link.purpose,
            token=link.token,
            expires_at=link.expires_at,
        )
    except CustomerEmailDeliveryError:
        # Never log the email address or one-time token, and never expose
        # account-existence or mail-provider status to the public caller.
        _log_security_event(
            "customer_email_delivery_failed",
            request,
            reason_code="smtp_delivery_failed",
        )


@app.get("/customer", response_class=HTMLResponse, include_in_schema=False)
def customer_portal() -> HTMLResponse:
    """Serve the standalone JAS-SI customer sign-up and sign-in portal."""
    portal_html = CUSTOMER_PORTAL_HTML
    preview_task_scope = (
        '<option value="agent:tasks:write">Submit Staging Agent task (one-time gate)</option>'
    )
    if settings.environment == "preview" and settings.agent_task_one_time_gate_enabled:
        portal_html = portal_html.replace(
            "<!-- JAS-SI_PREVIEW_AGENT_TASK_SCOPE -->",
            preview_task_scope,
        )
    else:
        portal_html = portal_html.replace(
            "<!-- JAS-SI_PREVIEW_AGENT_TASK_SCOPE -->",
            "",
        )
    return HTMLResponse(content=portal_html)


@app.post("/v1/customer/register", status_code=202)
def customer_register(
    payload: CustomerRegisterRequest,
    request: Request,
) -> dict:
    _enforce_customer_email_rate_limit(request)
    try:
        email = normalize_email(payload.email)
        organization = normalize_organization_name(payload.organization_name)
    except CustomerIdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    store = _get_customer_identity_store(request)
    sender = _get_customer_email_sender()
    try:
        try:
            link = store.register(email, organization)
        except CustomerIdentityConflict:
            # Resend only for a pending account; active accounts remain
            # indistinguishable from unknown accounts to prevent enumeration.
            link = store.issue_verification_link(email)
    except CustomerIdentityError:
        raise HTTPException(
            status_code=503,
            detail="Customer registration is temporarily unavailable",
        ) from None
    if link is not None:
        _send_customer_link_safely(request, sender, link)
    return {
        "message": "If the address is eligible, a verification link has been sent."
    }


@app.post("/v1/customer/login", status_code=202)
def customer_login(
    payload: CustomerEmailRequest,
    request: Request,
) -> dict:
    _enforce_customer_email_rate_limit(request)
    try:
        email = normalize_email(payload.email)
    except CustomerIdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    store = _get_customer_identity_store(request)
    sender = _get_customer_email_sender()
    try:
        link = store.issue_login_link(email)
    except CustomerIdentityError:
        raise HTTPException(
            status_code=503,
            detail="Customer sign-in is temporarily unavailable",
        ) from None
    if link is not None:
        _send_customer_link_safely(request, sender, link)
    return {
        "message": "If an active account exists, a sign-in link has been sent."
    }


@app.post("/v1/customer/verify-email")
def customer_verify_email(
    payload: CustomerTokenRequest,
    request: Request,
) -> dict:
    store = _get_customer_identity_store(request)
    try:
        account = store.verify_email(payload.token)
    except CustomerIdentityError:
        raise HTTPException(
            status_code=400,
            detail="The verification link is invalid or expired",
        ) from None
    _log_security_event(
        "customer_email_verified",
        request,
        tenant_id=str(account.tenant_id),
        account_id=str(account.account_id),
    )
    return {"verified": True, "message": "Email address verified. You may now sign in."}


@app.post("/v1/customer/session")
def customer_create_session(
    payload: CustomerTokenRequest,
    request: Request,
    response: Response,
) -> dict:
    store = _get_customer_identity_store(request)
    try:
        session = store.consume_login_link(payload.token)
    except CustomerIdentityError:
        raise HTTPException(
            status_code=400,
            detail="The sign-in link is invalid or expired",
        ) from None
    secure = settings.environment in {"preview", "production"}
    max_age = max(1, int((session.expires_at - datetime.now(timezone.utc)).total_seconds()))
    csrf_token = secrets.token_urlsafe(24)
    response.set_cookie(
        "jassi_customer_session",
        session.token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        "jassi_customer_csrf",
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )
    _log_security_event(
        "customer_session_created",
        request,
        tenant_id=str(session.account.tenant_id),
        account_id=str(session.account.account_id),
    )
    return _customer_account_response(session.account)


def _require_github_oauth_preview() -> None:
    """Keep customer GitHub OAuth disabled outside Preview and isolated tests."""
    if settings.environment not in {"preview", "test"}:
        raise HTTPException(status_code=404, detail="Not found")


def _get_github_oauth_components(request: Request):
    """Build OAuth components only from complete server-side configuration."""
    if not all((
        settings.customer_database_url,
        settings.customer_token_pepper,
        settings.github_oauth_client_id,
        settings.github_oauth_client_secret,
        settings.github_oauth_redirect_uri,
        settings.github_oauth_encryption_keyring,
        settings.github_oauth_active_key_version,
        settings.github_app_id,
    )):
        raise HTTPException(status_code=503, detail="GitHub OAuth is not configured")
    try:
        service = getattr(request.app.state, "github_oauth_service", None)
        if service is None:
            store = PostgresGitHubOAuthAttemptStore(
                settings.customer_database_url, settings.customer_token_pepper
            )
            cipher = GitHubOAuthVerifierCipher(
                keys=settings.github_oauth_encryption_keyring,
                active_key_version=settings.github_oauth_active_key_version,
            )
            service = GitHubOAuthService(
                store=store, cipher=cipher,
                client_id=settings.github_oauth_client_id,
                redirect_uri=settings.github_oauth_redirect_uri,
            )
        provider = getattr(request.app.state, "github_oauth_provider", None)
        if provider is None:
            provider = GitHubOAuthProvider(
                client_id=settings.github_oauth_client_id,
                client_secret=settings.github_oauth_client_secret,
            )
        verifier = getattr(request.app.state, "github_installation_ownership_verifier", None)
        if verifier is None:
            verifier = GitHubUserInstallationAccessVerifier(
                expected_app_id=settings.github_app_id
            )
        return service, provider, verifier
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="GitHub OAuth service is unavailable") from None


@app.post("/v1/customer/github/oauth/start")
def customer_github_oauth_start(
    payload: GitHubOAuthStartRequest, request: Request, response: Response
) -> dict:
    """Begin OAuth only from an authenticated, CSRF-protected customer session."""
    _require_github_oauth_preview()
    account = _require_customer_session(request)
    _require_customer_csrf(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    service, _, _ = _get_github_oauth_components(request)
    try:
        authorization_url = service.begin(
            session_token=session_token, account=account,
            installation_id=payload.installation_id,
        )
        from urllib.parse import parse_qs, urlsplit
        states = parse_qs(urlsplit(authorization_url).query, strict_parsing=True).get("state", [])
        if len(states) != 1 or not states[0]:
            raise GitHubOAuthServiceError("OAuth state was not generated")
    except (GitHubOAuthServiceError, ValueError):
        raise HTTPException(status_code=503, detail="GitHub OAuth could not be started") from None
    secure = settings.environment in {"preview", "production"}
    response.set_cookie(
        "jassi_github_oauth_state", states[0], max_age=300,
        httponly=True, secure=secure, samesite="lax",
        path="/v1/github/oauth/callback",
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {"authorization_url": authorization_url, "expires_in": 300}


@app.get("/v1/github/oauth/callback", response_class=HTMLResponse, include_in_schema=False)
def github_oauth_callback_page(request: Request) -> HTMLResponse:
    """Same-origin handoff: Lax state cookie on GET, Strict session on POST."""
    _require_github_oauth_preview()
    from urllib.parse import parse_qs
    query = parse_qs(request.url.query, keep_blank_values=True)
    states, codes = query.get("state", []), query.get("code", [])
    state_cookie = request.cookies.get("jassi_github_oauth_state")
    if (
        query.get("error") or len(states) != 1 or len(codes) != 1
        or not states[0] or not codes[0] or not state_cookie
        or not hmac.compare_digest(states[0], state_cookie)
    ):
        response = HTMLResponse(
            "<!doctype html><html><body><h1>GitHub connection could not be verified</h1></body></html>",
            status_code=400,
        )
    else:
        nonce = secrets.token_urlsafe(18)
        html = """<!doctype html><html><head><meta charset="utf-8">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width">
<title>Connecting GitHub — JAS-SI</title></head><body>
<p id="status">Verifying your GitHub connection…</p>
<script nonce="__NONCE__">
(async()=>{
 const q=new URLSearchParams(location.search);
 const one=k=>{const a=q.getAll(k);return a.length===1?a[0]:null};
 const state=one("state"),code=one("code");
 history.replaceState(null,"",location.pathname);
 const csrf=(()=>{const m=document.cookie.match(/(?:^|; )jassi_customer_csrf=([^;]+)/);return m?decodeURIComponent(m[1]):""})();
 if(!state||!code||!csrf){document.getElementById("status").textContent="Invalid callback. Return to JAS-SI and try again.";return;}
 try{
  const r=await fetch("/v1/github/oauth/callback/complete",{method:"POST",credentials:"same-origin",
   headers:{"Content-Type":"application/json","X-JAS-SI-CSRF":csrf},
   body:JSON.stringify({state,code})});
  const data=await r.json();
  document.getElementById("status").textContent=r.ok
   ?"GitHub ownership proof verified. A pending Installation claim was recorded; activation still requires reconciliation."
   :(data.detail||"GitHub connection could not be verified.");
 }catch(_){document.getElementById("status").textContent="GitHub connection could not be verified.";}
})();
</script></body></html>""".replace("__NONCE__", nonce)
        response = HTMLResponse(html)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ) if response.status_code == 200 else "default-src 'none'; frame-ancestors 'none'"
    return response


def _github_oauth_callback_response(content: dict, *, status_code: int = 200) -> JSONResponse:
    """Return a callback response that always clears the one-time state cookie."""
    response = JSONResponse(content=content, status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
    response.delete_cookie("jassi_github_oauth_state",
        path="/v1/github/oauth/callback", httponly=True,
        secure=settings.environment in {"preview", "production"}, samesite="lax")
    return response


@app.post("/v1/github/oauth/callback/complete")
def github_oauth_callback_complete(
    payload: GitHubOAuthCallbackRequest, request: Request
) -> JSONResponse:
    """Complete callback and clear state on every handled outcome."""
    try:
        _require_github_oauth_preview()
        _require_customer_csrf(request)
        account = _require_customer_session(request)
        state_cookie = request.cookies.get("jassi_github_oauth_state")
        if not state_cookie or not hmac.compare_digest(state_cookie, payload.state):
            raise HTTPException(status_code=400, detail="GitHub OAuth callback is invalid")
        session_token = request.cookies.get("jassi_customer_session") or ""
        service, provider, verifier = _get_github_oauth_components(request)
    except HTTPException as exc:
        return _github_oauth_callback_response({"detail": exc.detail}, status_code=exc.status_code)

    token = None
    token_revoked = False
    result = None
    failure_status = None
    failure_detail = None
    try:
        consumed = service.consume_callback(session_token=session_token, state=payload.state,
            authorization_code=payload.code)
        if consumed.tenant_id != account.tenant_id or consumed.account_id != account.account_id:
            raise GitHubOAuthServiceError("OAuth customer identity binding mismatch")
        token = provider.exchange_code(code=payload.code, code_verifier=consumed.code_verifier,
            redirect_uri=settings.github_oauth_redirect_uri)
        github_user = provider.authenticated_user(token)
        proof = verifier.verify(user_access_token=token.access_token,
            installation_id=consumed.installation_id)
        if (proof.user.user_id != github_user.github_user_id
            or proof.user.login.casefold() != github_user.login.casefold()):
            raise GitHubInstallationOwnershipError("GitHub user identity mismatch")
        claim_store = getattr(request.app.state, "github_installation_claim_store", None)
        if claim_store is None:
            claim_store = PostgresGitHubInstallationClaimStore(
                settings.customer_database_url, settings.customer_token_pepper)
        claim_id, claim_status, claimed_installation_id = claim_store.record(
            session_token=session_token, proof=proof)
        if claimed_installation_id != proof.installation_id:
            raise GitHubOAuthServiceError("Persisted Installation claim identity mismatch")
        result = {
            "status": "ownership_proof_verified_pending_reconciliation",
            "github_user": {"id": github_user.github_user_id, "login": github_user.login},
            "installation": {"installation_id": proof.installation_id, "app_id": proof.app_id,
                "account_id": proof.account_id, "account_login": proof.account_login,
                "account_type": proof.account_type},
            "reconciliation_required": True, "claim_id": str(claim_id),
            "persistence": "recorded", "claim_status": claim_status, "activation": "not_performed"}
    except GitHubInstallationClaimConflictError:
        failure_status, failure_detail = 409, "GitHub Installation is already claimed by another customer"
    except (GitHubOAuthServiceError, GitHubOAuthProviderError, GitHubInstallationOwnershipError):
        failure_status, failure_detail = 400, "GitHub ownership could not be verified"
    except Exception:
        failure_status, failure_detail = 503, "GitHub ownership verification is unavailable"
    finally:
        if token is not None:
            try:
                token_revoked = provider.revoke_token(token) is True
            except Exception:
                token_revoked = False

    if token is not None and not token_revoked:
        return _github_oauth_callback_response(
            {"detail": "GitHub authorization could not be securely finalized"}, status_code=503)
    if failure_status is not None:
        return _github_oauth_callback_response({"detail": failure_detail}, status_code=failure_status)
    return _github_oauth_callback_response(result or {"detail": "GitHub ownership could not be verified"})


@app.get(
    "/v1/customer/me",
    dependencies=[Security(customer_session_auth)],
)
def customer_me(request: Request) -> dict:
    session_token = request.cookies.get("jassi_customer_session")
    if not session_token:
        raise HTTPException(status_code=401, detail="Customer session is required")
    store = _get_customer_identity_store(request)
    try:
        account = store.authenticate_session(session_token)
    except Exception:
        raise HTTPException(status_code=503, detail="Customer session service is unavailable") from None
    if account is None:
        raise HTTPException(status_code=401, detail="Customer session is invalid or expired")
    return _customer_account_response(account)


@app.post("/v1/customer/logout")
def customer_logout(
    request: Request,
    response: Response,
    session_token: Optional[str] = Cookie(default=None, alias="jassi_customer_session"),
    csrf_cookie: Optional[str] = Cookie(default=None, alias="jassi_customer_csrf"),
    csrf_header: Optional[str] = Header(default=None, alias="X-JAS-SI-CSRF"),
) -> dict:
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    if session_token:
        store = _get_customer_identity_store(request)
        try:
            store.revoke_session(session_token)
        except Exception:
            raise HTTPException(status_code=503, detail="Customer sign-out is unavailable") from None
    response.delete_cookie("jassi_customer_session", path="/", httponly=True, samesite="strict")
    response.delete_cookie("jassi_customer_csrf", path="/", samesite="strict")
    return {"signed_out": True}


@app.get(
    "/v1/customer/usage",
    dependencies=[Security(customer_session_auth)],
)
def customer_usage_summary(request: Request) -> dict:
    """Return technical usage through a database routine bound to the live session."""
    _require_customer_session(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    store = _get_customer_usage_identity_store(request)
    try:
        since = datetime.now(timezone.utc) - timedelta(days=30)
        result = store.usage_summary(session_token, since)
        used = int(result.pop("current_month_units"))
        now = datetime.now(timezone.utc)
        period_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        if period_start.month == 12:
            period_end = period_start.replace(year=period_start.year + 1, month=1)
        else:
            period_end = period_start.replace(month=period_start.month + 1)
        monthly_limit = get_free_monthly_units()
        result["quota"] = {
            "period": "utc_calendar_month",
            "period_start": period_start.isoformat(),
            "resets_at": period_end.isoformat(),
            "monthly_limit": monthly_limit,
            "used_units": used,
            "remaining_units": max(0, monthly_limit - used),
            "exhausted": used >= monthly_limit,
        }
        return result
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer usage summary is temporarily unavailable",
        ) from None


@app.get(
    "/v1/customer/usage/events",
    dependencies=[Security(customer_session_auth)],
)
def customer_usage_events(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    before: Optional[datetime] = None,
    before_event_id: Optional[uuid.UUID] = None,
) -> dict:
    """Return a keyset page using tenant identity resolved inside PostgreSQL."""
    _require_customer_session(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    store = _get_customer_usage_identity_store(request)
    try:
        return store.usage_events(
            session_token, limit=limit, before=before,
            before_event_id=str(before_event_id) if before_event_id else None,
        )
    except CustomerIdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=503, detail="Customer usage history is temporarily unavailable") from None


@app.get(
    "/v1/customer/api-keys",
    dependencies=[Security(customer_session_auth)],
)
def customer_list_api_keys(request: Request) -> dict:
    _require_customer_session(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    # Preserve only the registry factory's already-sanitized HTTPException
    # details (for example, missing configuration versus unavailable service).
    # Do not let raw database or driver exceptions reach the client.
    registry = _get_customer_api_key_registry()
    try:
        if (
            settings.environment == "preview"
            and os.getenv("VERCEL_ENV", "").strip().lower() == "preview"
        ):
            # Require both independent environment indicators; Production cannot opt in
            # merely through an accidental JAS_SI_ENVIRONMENT override.
            registry.preview_connection_probe()
        keys = registry.customer_list_keys(session_token)
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Customer API keys are temporarily unavailable",
        ) from None
    return {"items": keys, "count": len(keys)}


def _log_customer_api_key_failure(request: Request, phase: str, exc: Exception) -> None:
    """Log safe API-key issuance diagnostics; never log exception messages or secrets."""
    payload = {
        "event_type": "customer_api_key_creation_failure",
        "phase": phase,
        "exception_type": type(exc).__name__,
        "request_id": getattr(request.state, "request_id", "unknown"),
    }
    cause = exc.__cause__ or exc.__context__
    for _ in range(4):
        if cause is None:
            break
        sqlstate = getattr(cause, "sqlstate", None)
        if isinstance(sqlstate, str) and re.fullmatch(r"[0-9A-Z]{5}", sqlstate):
            payload["database_sqlstate"] = sqlstate
            break
        cause = cause.__cause__ or cause.__context__
    try:
        logger.error(json.dumps(payload, separators=(",", ":"), sort_keys=True))
    except Exception:
        # Diagnostic logging must never change the fail-closed outcome.
        pass


@app.post(
    "/v1/customer/api-keys",
    status_code=201,
    dependencies=[Security(customer_session_auth), Depends(_document_customer_csrf)],
)
def customer_create_api_key(payload: CustomerApiKeyCreateRequest, request: Request, response: Response) -> dict:
    _require_customer_session(request)
    _require_customer_csrf(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    name = payload.key_name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Key name is required")
    scopes = frozenset(payload.scopes)
    if not scopes or not scopes.issubset(ALLOWED_SCOPES):
        raise HTTPException(status_code=422, detail="One or more API key scopes are invalid")

    request_id = getattr(request.state, "request_id", None)
    if not isinstance(request_id, str) or not request_id:
        request_id = str(uuid.uuid4())
    # Keep the response identifier and sanitized failure log correlated even
    # when the request-ID middleware did not populate request.state.
    request.state.request_id = request_id
    response.headers["X-JAS-SI-Request-ID"] = request_id
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    phase = "registry_initialization"
    try:
        registry = _get_customer_api_key_registry()
        if (
            settings.environment == "preview"
            and os.getenv("VERCEL_ENV", "").strip().lower() == "preview"
        ):
            phase = "preview_connection_probe"
            registry.preview_connection_probe()

        phase = "database_issue"
        expires_at = datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        issued = registry.customer_issue_key(session_token, name, scopes, expires_at)
    except Exception as exc:
        _log_customer_api_key_failure(request, phase, exc)
        raise HTTPException(
            status_code=503,
            detail="Customer API key could not be created",
            headers={
                "X-JAS-SI-Request-ID": request_id,
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
            },
        ) from None

    return {
        "key_id": str(issued.key_id), "key_name": name, "key_prefix": issued.prefix,
        "token": issued.token, "scopes": sorted(scopes),
        "expires_at": issued.expires_at.isoformat() if issued.expires_at else None,
        "warning": "Copy this API key now. It will not be shown again.",
    }


@app.post(
    "/v1/customer/api-keys/{key_id}/revoke",
    dependencies=[Security(customer_session_auth), Depends(_document_customer_csrf)],
)
def customer_revoke_api_key(key_id: str, request: Request) -> dict:
    _require_customer_session(request)
    _require_customer_csrf(request)
    session_token = request.cookies.get("jassi_customer_session") or ""
    try:
        parsed_key_id = uuid.UUID(key_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="API key not found") from None
    registry = _get_customer_api_key_registry()
    try:
        revoked = registry.customer_revoke_key(session_token, parsed_key_id)
    except ApiKeyError:
        raise HTTPException(status_code=503, detail="Customer API key revocation is temporarily unavailable") from None
    if not revoked:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"revoked": True, "key_id": str(parsed_key_id)}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def developer_console() -> HTMLResponse:
    """Serve the public JAS-SI developer landing page."""
    return HTMLResponse(content=DASHBOARD_HTML)


@app.get("/demo", response_class=HTMLResponse, include_in_schema=False)
def verification_demo() -> HTMLResponse:
    """Serve an explicitly synthetic, non-interactive-with-backend walkthrough."""
    return HTMLResponse(content=DEMO_HTML)


@app.get("/live-demo", response_class=HTMLResponse, include_in_schema=False)
def live_github_demo() -> HTMLResponse:
    """Serve a live, read-only GitHub evidence API console."""
    return HTMLResponse(content=LIVE_GITHUB_DEMO_HTML)


@app.get("/plans")
def public_plan_catalog() -> dict:
    """Expose public plan metadata without enabling paid checkout."""
    return get_plan_catalog()


@app.get("/pricing")
def public_pricing_catalog() -> dict:
    """Compatibility alias for the public pricing preview; checkout remains disabled."""
    return get_plan_catalog()


@app.get("/health")
def health() -> dict:
    """Public liveness endpoint; never return secret configuration."""
    return {
        "service": settings.service_name,
        "status": "ok",
        "api_enabled": settings.api_enabled,
    }


@app.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
def readiness() -> JSONResponse:
    """Report API startup readiness separately from Agent Runtime readiness."""
    if not settings.api_enabled or not getattr(app.state, "startup_ready", False):
        return JSONResponse(
            status_code=503,
            content={
                "component": "api",
                "status": "not_ready",
                "agent_runtime": "not_verified",
            },
        )
    return JSONResponse(
        status_code=200,
        content={
            "component": "api",
            "status": "ready",
            "agent_runtime": "not_verified",
        },
    )


@app.get("/v1/usage", dependencies=[Depends(_require_api_key)])
def usage_summary(request: Request, since: Optional[datetime] = None) -> dict:
    """Return only the authenticated tenant technical usage totals."""
    tenant_id = getattr(request.state, "tenant_id", None)
    if not tenant_id:
        raise HTTPException(status_code=403, detail="Tenant-scoped API key authentication is required")
    if not settings.database_url:
        raise HTTPException(status_code=503, detail="Usage storage is not configured")
    window_start = since or (datetime.now(timezone.utc) - timedelta(days=30))
    if window_start.tzinfo is None:
        raise HTTPException(status_code=422, detail="since must include a timezone")
    try:
        meter = getattr(request.app.state, "usage_meter", None)
        if meter is None:
            meter = PostgresUsageMeter(settings.database_url)
        candidate_digest = getattr(request.state, "api_key_candidate_digest", None)
        api_key_id = getattr(request.state, "api_key_id", None)
        if not api_key_id or not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
            raise RuntimeError("Authenticated API-key proof is unavailable")
        result = meter.summary_authenticated(
            api_key_id=api_key_id, candidate_digest=candidate_digest,
            since=window_start, tenant_id_for_response=tenant_id,
        )
        result["quota"] = meter.quota_status_authenticated(
            api_key_id=api_key_id, candidate_digest=candidate_digest,
            monthly_limit=get_free_monthly_units(),
        )
        return result
    except Exception:
        raise HTTPException(status_code=503, detail="Tenant usage summary is temporarily unavailable") from None

@app.get("/v1/usage/events", dependencies=[Depends(_require_api_key)])
def usage_events(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    before: Optional[datetime] = None,
    before_event_id: Optional[str] = None,
) -> dict:
    """Return a bounded, keyset-paginated history for the authenticated API key."""
    if not settings.database_url:
        raise HTTPException(status_code=503, detail="Usage storage is not configured")
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    if (before is None) != (before_event_id is None):
        raise HTTPException(status_code=422, detail="before and before_event_id must be provided together")
    if before_event_id is not None:
        try:
            uuid.UUID(before_event_id)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="before_event_id must be a UUID") from None
    if before is not None and before.tzinfo is None:
        raise HTTPException(status_code=422, detail="before must include a timezone")
    api_key_id = getattr(request.state, "api_key_id", None)
    candidate_digest = getattr(request.state, "api_key_candidate_digest", None)
    if not api_key_id or not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
        raise HTTPException(status_code=403, detail="Authenticated API-key proof is unavailable")
    try:
        meter = getattr(request.app.state, "usage_meter", None)
        if meter is None:
            meter = PostgresUsageMeter(settings.database_url)
        return meter.events_authenticated(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            limit=limit,
            before=before,
            before_event_id=before_event_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=503, detail="Tenant usage history is temporarily unavailable") from None


def _get_agent_task_store(request: Request) -> PostgresAgentTaskStore:
    """Return a task store only after its database-owned boundary is verified."""
    store = getattr(request.app.state, "agent_task_store", None)
    if store is not None:
        return store
    if not settings.database_url:
        raise HTTPException(status_code=503, detail="Agent task storage is not configured")
    try:
        store = PostgresAgentTaskStore(
            settings.database_url,
            one_time_gate=settings.agent_task_one_time_gate_enabled is True,
        )
        if store.verify_schema() is not True:
            raise RuntimeError("Agent task database routines are not ready")
        request.app.state.agent_task_store = store
        return store
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Agent task storage is temporarily unavailable",
        ) from None


_AGENT_TASK_REVIEW_SCHEMA_TTL_SECONDS = 30.0


def _get_agent_task_review_store(request: Request) -> PostgresAgentTaskStore:
    """Return task storage only while its customer-review DB boundary is fresh."""
    store = _get_agent_task_store(request)
    cached_store = getattr(request.app.state, "agent_task_review_boundary_store", None)
    verified_at = getattr(request.app.state, "agent_task_review_boundary_verified_at", None)
    if (
        cached_store is store
        and isinstance(verified_at, (int, float))
        and time.monotonic() - verified_at < _AGENT_TASK_REVIEW_SCHEMA_TTL_SECONDS
    ):
        return store
    try:
        if store.verify_review_schema() is not True:
            raise RuntimeError("Human review database boundary is not installed")
        request.app.state.agent_task_review_boundary_store = store
        request.app.state.agent_task_review_boundary_verified_at = time.monotonic()
        return store
    except Exception:
        request.app.state.agent_task_review_boundary_store = None
        request.app.state.agent_task_review_boundary_verified_at = None
        raise HTTPException(
            status_code=503,
            detail="Human review service is not securely configured",
        ) from None


def _agent_task_api_key_context(request: Request) -> tuple[uuid.UUID, bytes]:
    """Require a real tenant-scoped API-key proof for every task operation."""
    key_id = getattr(request.state, "api_key_id", None)
    digest = getattr(request.state, "api_key_candidate_digest", None)
    if not key_id or not isinstance(digest, bytes) or len(digest) != 32:
        raise HTTPException(
            status_code=403,
            detail="Tenant-scoped API key authentication is required",
        )
    try:
        return uuid.UUID(key_id), digest
    except (TypeError, ValueError):
        raise HTTPException(status_code=403, detail="API key identity is invalid") from None


def _agent_task_response(task) -> dict:
    return {
        "task_id": str(task.task_id),
        "task_type": task.task_type,
        "status": task.status,
        "input_payload": task.input_payload,
        "result_payload": task.result_payload,
        "error_code": task.error_code,
        "attempt_count": task.attempt_count,
        "max_attempts": task.max_attempts,
        "created_at": task.created_at.isoformat(),
        "updated_at": task.updated_at.isoformat(),
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
        "verification_status": "NOT_VERIFIED",
        "review_required": False,
        "verification_reason_code": None,
    }

@app.post(
    "/v1/agent/tasks",
    status_code=202,
    dependencies=[Depends(_require_api_key)],
)
def submit_agent_task(
    payload: AgentTaskCreateRequest,
    request: Request,
    event_store: SecurityEventStore = Depends(get_security_event_store),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> AgentTaskSubmissionResponse:
    """Persist a metered task request; execution remains disabled without a ready worker host."""
    if getattr(request.app.state, "agent_task_submission_enabled", False) is not True:
        raise HTTPException(
            status_code=503,
            detail="Agent task execution is not currently available",
        )
    _validate_agent_task_input(payload)
    api_key_id, candidate_digest = _agent_task_api_key_context(request)
    store = _get_agent_task_store(request)
    try:
        submission = store.create(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            idempotency_key=idempotency_key or request.state.request_id,
            task_type=payload.task_type,
            input_payload=payload.input_payload,
            max_attempts=payload.max_attempts,
        )
    except AgentTaskIdempotencyConflict:
        raise HTTPException(status_code=409, detail="Idempotency key conflicts with a different task") from None
    except (AgentTaskStoreError, ValueError):
        raise HTTPException(status_code=503, detail="Agent task could not be persisted") from None

    if not _log_security_event(
        "agent_task_submitted",
        request,
        event_store,
        task_id=str(submission.task.task_id),
        task_type=submission.task.task_type,
        created=submission.created,
    ):
        raise HTTPException(status_code=503, detail="Agent task audit could not be persisted")
    return {
        "task": _agent_task_response(submission.task),
        "created": submission.created,
        "execution_status": "persisted_pending_worker",
        "note": "Task is durably persisted; no Worker dispatch or execution is confirmed. Independent verification is required after execution.",
    }


@app.get(
    "/v1/agent/tasks/{task_id}",
    dependencies=[Depends(_require_api_key)],
)
def get_agent_task(task_id: str, request: Request) -> AgentTaskGetResponse:
    try:
        parsed_task_id = uuid.UUID(task_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="Agent task not found") from None
    api_key_id, candidate_digest = _agent_task_api_key_context(request)
    store = _get_agent_task_store(request)
    try:
        task = store.get(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            task_id=parsed_task_id,
        )
    except (AgentTaskStoreError, ValueError):
        raise HTTPException(status_code=503, detail="Agent task retrieval is unavailable") from None
    if task is None:
        raise HTTPException(status_code=404, detail="Agent task not found")
    try:
        review_metadata = store.get_review_metadata(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            task_id=parsed_task_id,
        )
    except (AgentTaskStoreError, ValueError):
        raise HTTPException(status_code=503, detail="Agent task review metadata is unavailable") from None

    response = _agent_task_response(task)
    response.update(review_metadata)
    if response["review_required"] is True:
        response["verification_status"] = "INCONCLUSIVE"
    else:
        response["verification_status"] = "NOT_VERIFIED"
    return {
        "task": response,
        "verification_status": response["verification_status"],
        "note": (
            "Independent verification was inconclusive; human review is required."
            if response["review_required"]
            else "Task persistence state is not independent verification of reality."
        ),
    }



@app.get(
    "/v1/customer/agent/tasks/review-queue",
    dependencies=[Security(customer_session_auth)],
)
def get_customer_agent_task_review_queue(
    request: Request, limit: int = Query(default=50, ge=1, le=100)
) -> dict:
    """Return the authenticated tenant's sanitized human-review queue."""
    account = _require_customer_session(request)
    store = _get_agent_task_review_store(request)
    try:
        items = store.list_human_review_queue(
            tenant_id=account.tenant_id,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except AgentTaskStoreError:
        raise HTTPException(
            status_code=503,
            detail="Human review queue is temporarily unavailable",
        ) from None
    return {"items": items, "count": len(items)}


@app.get(
    "/v1/customer/agent/tasks/{task_id}/review-history",
    dependencies=[Security(customer_session_auth)],
)
def get_customer_agent_task_review_history(
    task_id: str, request: Request, limit: int = Query(default=50, ge=1, le=100),
) -> dict:
    """Return append-only review events for one task owned by this tenant."""
    account = _require_customer_session(request)
    try:
        parsed_task_id = uuid.UUID(task_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="Agent task not found") from None
    store = _get_agent_task_review_store(request)
    try:
        history = store.get_human_review_history(
            tenant_id=account.tenant_id,
            task_id=parsed_task_id,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except AgentTaskStoreError:
        raise HTTPException(
            status_code=503,
            detail="Human review history is temporarily unavailable",
        ) from None
    if history is None:
        raise HTTPException(status_code=404, detail="Agent task not found")
    return history


@app.post(
    "/v1/customer/agent/tasks/{task_id}/review",
    dependencies=[
        Security(customer_session_auth),
        Depends(_document_customer_csrf),
    ],
)
def decide_agent_task_human_review(
    task_id: str,
    payload: AgentTaskHumanReviewRequest,
    request: Request,
    event_store: SecurityEventStore = Depends(get_security_event_store),
    idempotency_key: str = Header(..., alias="Idempotency-Key"),
) -> dict:
    """Record a tenant-owner review decision using the browser's live session."""
    account = _require_customer_session(request)
    _require_customer_csrf(request)
    try:
        parsed_task_id = uuid.UUID(task_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="Agent task not found") from None

    if payload.decision not in {"request_more_evidence", "close_unverified"}:
        raise HTTPException(status_code=422, detail="Unsupported human review decision")
    if re.fullmatch(r"[A-Z0-9_]{1,64}", payload.reason_code) is None:
        raise HTTPException(status_code=422, detail="Invalid human review reason code")
    if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", idempotency_key) is None:
        raise HTTPException(status_code=422, detail="A valid Idempotency-Key header is required")

    # The customer schema has a UNIQUE constraint on tenant_id, so this
    # authenticated active account is the sole current tenant owner. If that
    # invariant is relaxed, explicit reviewer roles must be added before this
    # endpoint can be used for multi-account tenants.
    store = _get_agent_task_review_store(request)

    try:
        result = store.record_human_review_decision(
            task_id=parsed_task_id,
            tenant_id=account.tenant_id,
            reviewer_account_id=account.account_id,
            decision=payload.decision,
            reason_code=payload.reason_code,
            idempotency_key=idempotency_key,
        )
    except AgentTaskNotFound:
        raise HTTPException(status_code=404, detail="Agent task not found") from None
    except AgentTaskReviewConflict:
        raise HTTPException(
            status_code=409,
            detail="Task review decision conflicts with its current state",
        ) from None
    except AgentTaskAuditIntegrityError:
        _log_security_event(
            "human_review_audit_integrity_failure",
            request,
            event_store,
            task_id=str(parsed_task_id),
            reason_code="append_only_guard_rejected_mutation",
            sqlstate="55000",
        )
        raise HTTPException(
            status_code=503,
            detail="Human review audit integrity check failed",
        ) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except AgentTaskStoreError:
        raise HTTPException(
            status_code=503,
            detail="Human review decision could not be securely persisted",
        ) from None

    return {
        "task_id": str(parsed_task_id),
        "decision": payload.decision,
        **result,
        "verified_success": False,
    }


@app.post(
    "/v1/agent/tasks/{task_id}/cancel",
    dependencies=[Depends(_require_api_key)],
)
def cancel_agent_task(
    task_id: str,
    request: Request,
    event_store: SecurityEventStore = Depends(get_security_event_store),
) -> AgentTaskCancelResponse:
    try:
        parsed_task_id = uuid.UUID(task_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="Agent task not found") from None
    api_key_id, candidate_digest = _agent_task_api_key_context(request)
    store = _get_agent_task_store(request)
    try:
        cancelled = store.cancel(
            api_key_id=api_key_id,
            candidate_digest=candidate_digest,
            task_id=parsed_task_id,
        )
    except (AgentTaskStoreError, ValueError):
        raise HTTPException(status_code=503, detail="Agent task cancellation is unavailable") from None
    if not cancelled:
        raise HTTPException(status_code=404, detail="Agent task not found or no longer cancellable")
    if not _log_security_event(
        "agent_task_cancellation_requested",
        request,
        event_store,
        task_id=str(parsed_task_id),
    ):
        raise HTTPException(status_code=503, detail="Agent task cancellation audit could not be persisted")
    return {"task_id": str(parsed_task_id), "cancellation_requested": True}




@app.post(
    "/v1/authorize",
    dependencies=[Depends(_require_api_key)],
)
def authorize(
    payload: AuthorizeRequest,
    request: Request,
    event_store: SecurityEventStore = Depends(get_security_event_store),
) -> dict:
    try:
        decision = _sdk.authorize(
            action_id=payload.action_id,
            action=payload.action,
            resource=payload.resource,
        )
    except Exception:
        _log_security_event(
            "authorization_error",
            request,
            event_store,
            status_code=503,
            reason_code="evaluation_unavailable",
        )
        raise HTTPException(
            status_code=503,
            detail="Authorization evaluation unavailable",
        ) from None

    persisted = _log_security_event(
        "authorization_evaluated",
        request,
        event_store,
        status_code=200,
        action_id=decision.action_id,
        allowed=bool(decision.allowed),
        reason_code="allowed" if decision.allowed else "denied",
    )

    if not persisted:
        raise HTTPException(
            status_code=503,
            detail="Authorization result could not be securely audited",
        )

    return {
        "action_id": decision.action_id,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "grant_id": decision.grant_id,
        "executed": False,
    }


@app.post(
    "/v1/verify",
    dependencies=[Depends(_require_api_key)],
)
def verify(
    payload: VerifyRequest,
    request: Request,
    event_store: SecurityEventStore = Depends(get_security_event_store),
) -> dict:
    report = ActionReport(
        action_id=payload.action_id,
        claimed_success=payload.claimed_success,
    )

    evidence = None
    evidence_submitted = (
        payload.observed_state is not None
        or payload.evidence_ref is not None
    )

    if evidence_submitted:
        if not payload.observed_state or not payload.evidence_ref:
            _log_security_event(
                "verification_input_rejected",
                request,
                event_store,
                status_code=422,
                reason_code="incomplete_evidence",
            )
            raise HTTPException(
                status_code=422,
                detail=(
                    "observed_state and evidence_ref must both be "
                    "provided when evidence is supplied"
                ),
            )

        evidence = VerificationEvidence(
            action_id=payload.action_id,
            observed_state=payload.observed_state,
            evidence_ref=payload.evidence_ref,
            collected_independently=False,
        )

    try:
        result = _sdk.verify(report, evidence)
    except Exception:
        _log_security_event(
            "verification_error",
            request,
            event_store,
            status_code=503,
            reason_code="verification_unavailable",
        )
        raise HTTPException(
            status_code=503,
            detail="Outcome verification unavailable",
        ) from None

    status = getattr(result.status, "value", result.status)

    persisted = _log_security_event(
        "outcome_verification_evaluated",
        request,
        event_store,
        status_code=200,
        action_id=result.action_id,
        verification_status=str(status)[:64],
    )

    if not persisted:
        raise HTTPException(
            status_code=503,
            detail="Verification result could not be securely audited",
        )

    return {
        "action_id": result.action_id,
        "status": status,
        "reason": result.reason,
        "evidence_origin": (
            "caller_submitted"
            if evidence_submitted
            else "not_provided"
        ),
    }


# Include GitHub Evidence Verification router with API key protection.
app.include_router(
    github_verify_router,
    dependencies=[Depends(_require_api_key)],
)

# GitHub App webhook intake is authenticated independently from customer API keys.
# It only records an authenticated delivery; it never establishes tenant ownership.
_GITHUB_WEBHOOK_MAX_BODY_BYTES = 196_608


@app.post("/webhooks/github", include_in_schema=False)
async def receive_github_webhook(request: Request) -> JSONResponse:
    """Authenticate and durably record one GitHub App webhook delivery."""
    secret = settings.github_webhook_secret
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise HTTPException(
            status_code=503,
            detail="GitHub webhook intake is not configured",
        )

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Invalid webhook content length",
            ) from None
        if declared_length < 0 or declared_length > _GITHUB_WEBHOOK_MAX_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Webhook body exceeds the size limit",
            )

    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > _GITHUB_WEBHOOK_MAX_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Webhook body exceeds the size limit",
            )
    raw_body = bytes(raw)

    try:
        verify_github_webhook_signature(
            secret=secret,
            raw_body=raw_body,
            signature_header=request.headers.get("x-hub-signature-256", ""),
        )
    except GitHubWebhookError:
        raise HTTPException(
            status_code=401,
            detail="GitHub webhook signature is invalid",
        ) from None

    try:
        event = parse_verified_github_webhook(
            delivery_id=request.headers.get("x-github-delivery", ""),
            event_name=request.headers.get("x-github-event", ""),
            raw_body=raw_body,
        )
    except GitHubWebhookError:
        raise HTTPException(
            status_code=400,
            detail="GitHub webhook event is invalid",
        ) from None

    inbox = getattr(request.app.state, "github_webhook_inbox", None)
    if inbox is None:
        if not settings.github_webhook_database_url:
            raise HTTPException(
                status_code=503,
                detail="GitHub webhook persistence is not configured",
            )
        try:
            inbox = PostgresGitHubWebhookInbox(
                settings.github_webhook_database_url
            )
            request.app.state.github_webhook_inbox = inbox
        except Exception:
            raise HTTPException(
                status_code=503,
                detail="GitHub webhook persistence is unavailable",
            ) from None

    try:
        receipt = inbox.receive(
            delivery_id=event.delivery_id,
            event_name=event.event_name,
            action=event.action,
            installation_id=event.installation_id,
            raw_body_sha256=hashlib.sha256(raw_body).digest(),
            payload=event.payload,
        )
    except Exception:
        # Do not expose DSNs, database errors, or payload data to the caller.
        raise HTTPException(
            status_code=503,
            detail="GitHub webhook delivery could not be durably recorded",
        ) from None

    return JSONResponse(
        status_code=202,
        content={
            "accepted": True,
            "delivery_id": receipt.delivery_id,
            "duplicate": not receipt.inserted,
            "state": receipt.status,
        },
    )


# Temporary, fail-closed Staging-only diagnostic. Remove after one authorized check.
_STAGING_AUTH_DIAGNOSTIC_BRANCH = "feat/staging-one-time-agent-task-gate-v1"
_STAGING_AUTH_DIAGNOSTIC_DB_HOST = (
    "ep-flat-brook-b3c3jzdw.c-4.ap-southeast-1.aws.neon.tech"
)
_STAGING_AUTH_DIAGNOSTIC_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


@app.post("/_internal/staging-auth-diagnostics", include_in_schema=False)
async def staging_auth_diagnostics(
    request: Request,
    diagnostic_token: Optional[str] = Header(
        default=None,
        alias="X-JAS-SI-Staging-Diagnostic-Token",
    ),
) -> JSONResponse:
    """Return two booleans only; never authenticate or mutate API-key state."""
    configured_token = os.getenv("JAS_SI_STAGING_AUTH_DIAGNOSTICS_TOKEN")
    enabled = os.getenv("JAS_SI_STAGING_AUTH_DIAGNOSTICS_ENABLED") == "true"
    branch = os.getenv("VERCEL_GIT_COMMIT_REF")
    platform_environment = os.getenv("VERCEL_ENV")

    # Require both app and platform environment, plus the exact staging branch.
    # Missing configuration, Production, and every other Preview fail as 404.
    if (
        settings.environment != "preview"
        or platform_environment != "preview"
        or branch != _STAGING_AUTH_DIAGNOSTIC_BRANCH
        or not enabled
        or not isinstance(configured_token, str)
        or len(configured_token) < 32
        or not isinstance(diagnostic_token, str)
        or len(diagnostic_token) > 256
        or not hmac.compare_digest(
            diagnostic_token.encode("utf-8"),
            configured_token.encode("utf-8"),
        )
    ):
        return JSONResponse(
            status_code=404,
            content={"detail": "Not found"},
            headers=_STAGING_AUTH_DIAGNOSTIC_HEADERS,
        )

    matches_staging_endpoint: Optional[bool] = None
    if isinstance(settings.database_url, str) and settings.database_url:
        try:
            runtime_host = urlsplit(settings.database_url).hostname
            if runtime_host:
                matches_staging_endpoint = (
                    runtime_host.lower() == _STAGING_AUTH_DIAGNOSTIC_DB_HOST
                )
        except Exception:
            matches_staging_endpoint = None

    digest_matches: Optional[bool] = None
    try:
        # The request body is held only in memory and is never logged or audited.
        raw_body = bytearray()
        async for chunk in request.stream():
            raw_body.extend(chunk)
            if len(raw_body) > 1024:
                raise ValueError("diagnostic body too large")
        payload = json.loads(bytes(raw_body).decode("utf-8"))
            api_key = payload.get("api_key") if isinstance(payload, dict) else None
            if (
                isinstance(payload, dict)
                and set(payload) == {"api_key"}
                and isinstance(api_key, str)
                and len(api_key) <= 256
            ):
                try:
                    key_id, secret = parse_token(api_key)
                except ApiKeyError:
                    digest_matches = False
                else:
                    if settings.database_url and settings.api_key_pepper:
                        import psycopg

                        candidate_digest = _digest(secret, settings.api_key_pepper)
                        # SET TRANSACTION READ ONLY is the first SQL statement.
                        # This direct lookup intentionally avoids authenticate(),
                        # whose database routine updates last_used_at.
                        with psycopg.connect(settings.database_url) as connection:
                            with connection.cursor() as cursor:
                                cursor.execute("SET TRANSACTION READ ONLY")
                                # Use the existing narrowly-scoped auth-owner role.
                                # The read-only transaction prevents its UPDATE grant
                                # from changing last_used_at.
                                cursor.execute(
                                    "SET LOCAL ROLE jas_si_api_key_auth_owner"
                                )
                                cursor.execute(
                                    "SELECT secret_digest, pepper_version "
                                    "FROM public.jas_si_api_keys WHERE key_id = %s",
                                    (key_id,),
                                )
                                row = cursor.fetchone()
                        if row is None:
                            digest_matches = False
                        elif int(row[1]) != PEPPER_VERSION:
                            digest_matches = False
                        else:
                            stored_digest = bytes(row[0])
                            digest_matches = (
                                len(stored_digest) == 32
                                and hmac.compare_digest(
                                    candidate_digest,
                                    stored_digest,
                                )
                            )
    except Exception:
        # Fail closed without exposing SQL, DSN, key, pepper, or digest details.
        digest_matches = None

    return JSONResponse(
        content={
            "matches_staging_endpoint": matches_staging_endpoint,
            "digest_matches": digest_matches,
        },
        headers=_STAGING_AUTH_DIAGNOSTIC_HEADERS,
    )
