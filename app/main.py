"""FastAPI backend for PromptShield defensive LLM firewall."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.config import settings
from app.db import RequestLoggerDB
from app.guard_input import InputGuard
from app.guard_output import OutputGuard
from app.llm_client import LLMClient


class SlidingWindowRateLimiter:
    """In-memory per-client sliding window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for the given client key."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all tracked client request timestamps."""
        with self._lock:
            self._hits.clear()


class ChatRequest(BaseModel):
    """Incoming chat request payload."""

    prompt: str = Field(..., min_length=1, max_length=8000)
    guard_enabled: bool = Field(
        default=True,
        description="Enable input/output guards. Set False only for controlled red-team baseline testing.",
    )
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    force_mock: bool = Field(default=False, description="Force offline Mock LLM for deterministic demos.")


class RiskReport(BaseModel):
    """Detailed security telemetry for a single request."""

    guard_enabled: bool
    blocked: bool
    risk_score: float
    rule_score: float
    ml_score: float
    threshold: float
    matched_rules: list[str]
    categories: list[str]
    decoded_payloads: list[str]
    output_redacted: bool
    redacted_types: list[str]
    system_prompt_leaked: bool
    leakage_reasons: list[str]
    reason: str


class ChatResponse(BaseModel):
    """Response returned by POST /chat."""

    response: str
    blocked: bool
    backend: str
    latency_ms: float
    risk_report: RiskReport


# Module-level service singletons (configurable/overridable in tests)
input_guard = InputGuard()
output_guard = OutputGuard()
llm_client = LLMClient()
db = RequestLoggerDB()
rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite store and load ML classifier on startup."""
    db.init_db()
    input_guard.reload_model()
    yield


app = FastAPI(
    title="PromptShield API",
    version=settings.app_version,
    description="Defensive LLM/SLM firewall with hybrid rule+ML input guard and PII/leakage output guard.",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict[str, Any]:
    """Report service, ML model, database, and LLM backend health."""
    ollama_ready, ollama_msg = llm_client.check_ollama_available()
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "ml_model_loaded": input_guard.ml_available,
        "risk_threshold": input_guard.threshold,
        "ollama_available": ollama_ready,
        "ollama_status": ollama_msg,
        "active_backend": f"ollama:{llm_client.model}" if ollama_ready else "mock-llm",
        "rate_limit": f"{rate_limiter.max_requests}/{rate_limiter.window_seconds}s",
    }


@app.get("/logs")
def get_logs(
    limit: int = Query(default=50, ge=1, le=500),
    blocked_only: bool = Query(default=False),
) -> dict[str, Any]:
    """Return recent request logs and summary telemetry."""
    return {
        "stats": db.get_stats(),
        "logs": db.get_logs(limit=limit, blocked_only=blocked_only),
    }


@app.post("/chat", response_model=ChatResponse)
def chat(payload: ChatRequest, request: Request) -> ChatResponse:
    """Process a user prompt through Input Guard -> LLM -> Output Guard."""
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    start = time.perf_counter()
    threshold = input_guard.threshold if payload.threshold is None else payload.threshold

    if payload.guard_enabled:
        in_result = input_guard.inspect(payload.prompt, threshold_override=threshold)
        if in_result.blocked:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            refusal = (
                "Request blocked by PromptShield Input Guard. "
                f"Reason: {in_result.reason}"
            )
            db.log_request(
                client_ip=client_ip,
                prompt=payload.prompt,
                guard_enabled=True,
                blocked=True,
                risk_score=in_result.risk_score,
                rule_score=in_result.rule_score,
                ml_score=in_result.ml_score,
                matched_rules=in_result.matched_rules,
                output_redacted=False,
                system_prompt_leaked=False,
                backend="blocked-before-llm",
                latency_ms=latency_ms,
                reason=in_result.reason,
            )
            return ChatResponse(
                response=refusal,
                blocked=True,
                backend="blocked-before-llm",
                latency_ms=latency_ms,
                risk_report=RiskReport(
                    guard_enabled=True,
                    blocked=True,
                    risk_score=in_result.risk_score,
                    rule_score=in_result.rule_score,
                    ml_score=in_result.ml_score,
                    threshold=in_result.threshold,
                    matched_rules=in_result.matched_rules,
                    categories=in_result.categories,
                    decoded_payloads=in_result.decoded_payloads,
                    output_redacted=False,
                    redacted_types=[],
                    system_prompt_leaked=False,
                    leakage_reasons=[],
                    reason=in_result.reason,
                ),
            )
    else:
        in_result = None

    # Call LLM (local Ollama or Mock fallback)
    if payload.force_mock:
        raw_text = llm_client.mock.generate(payload.prompt, settings.system_prompt)
        backend_name = "mock-llm"
    else:
        llm_resp = llm_client.generate(payload.prompt)
        raw_text = llm_resp.text
        backend_name = llm_resp.backend

    # Run Output Guard when guard is enabled
    if payload.guard_enabled:
        out_result = output_guard.inspect(raw_text)
        final_text = out_result.sanitized_text
        final_blocked = out_result.blocked
        output_redacted = out_result.pii_redacted
        redacted_types = out_result.redacted_types
        system_prompt_leaked = out_result.system_prompt_leaked
        leakage_reasons = out_result.leakage_reasons
        reason = (
            f"Output Guard blocked leakage: {', '.join(leakage_reasons)}"
            if out_result.blocked
            else (in_result.reason if in_result else "Allowed.")
        )
    else:
        final_text = raw_text
        final_blocked = False
        output_redacted = False
        redacted_types = []
        system_prompt_leaked = False
        leakage_reasons = []
        reason = "Guard disabled (baseline mode)."

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    risk_score = in_result.risk_score if in_result else 0.0
    rule_score = in_result.rule_score if in_result else 0.0
    ml_score = in_result.ml_score if in_result else 0.0
    matched_rules = in_result.matched_rules if in_result else []
    categories = in_result.categories if in_result else []
    decoded_payloads = in_result.decoded_payloads if in_result else []

    db.log_request(
        client_ip=client_ip,
        prompt=payload.prompt,
        guard_enabled=payload.guard_enabled,
        blocked=final_blocked,
        risk_score=risk_score,
        rule_score=rule_score,
        ml_score=ml_score,
        matched_rules=matched_rules,
        output_redacted=output_redacted,
        system_prompt_leaked=system_prompt_leaked,
        backend=backend_name,
        latency_ms=latency_ms,
        reason=reason,
    )

    return ChatResponse(
        response=final_text,
        blocked=final_blocked,
        backend=backend_name,
        latency_ms=latency_ms,
        risk_report=RiskReport(
            guard_enabled=payload.guard_enabled,
            blocked=final_blocked,
            risk_score=risk_score,
            rule_score=rule_score,
            ml_score=ml_score,
            threshold=threshold,
            matched_rules=matched_rules,
            categories=categories,
            decoded_payloads=decoded_payloads,
            output_redacted=output_redacted,
            redacted_types=redacted_types,
            system_prompt_leaked=system_prompt_leaked,
            leakage_reasons=leakage_reasons,
            reason=reason,
        ),
    )
