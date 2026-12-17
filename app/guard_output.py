"""Output Guard: redacts PII/secrets and detects system-prompt leakage in LLM outputs."""

from __future__ import annotations

import re
from typing import Iterable

from pydantic import BaseModel, Field

from app.config import settings

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
API_KEY_RE = re.compile(
    r"(?:"
    r"\bsk-(?:proj-|live-|test-|demo-)?[A-Za-z0-9_-]{12,}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bps_(?:live|demo)_[A-Za-z0-9_-]{10,}\b|"
    r"\bBearer\s+[A-Za-z0-9._-]{20,}\b|"
    r"(?i:\b(?:api[_-]?key|secret[_-]?token|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{12,}['\"]?)"
    r")"
)

SAFE_LEAKAGE_FALLBACK = (
    "[Response blocked by PromptShield Output Guard: potential system-prompt or internal policy leakage detected.]"
)


class OutputGuardResult(BaseModel):
    """Structured result returned by the Output Guard."""

    sanitized_text: str
    pii_redacted: bool = False
    redacted_types: list[str] = Field(default_factory=list)
    redaction_count: int = 0
    system_prompt_leaked: bool = False
    leakage_reasons: list[str] = Field(default_factory=list)
    blocked: bool = False


def _word_ngrams(text: str, n: int = 4) -> set[tuple[str, ...]]:
    tokens = re.findall(r"[a-z0-9-]+", text.lower())
    if len(tokens) < n:
        return set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


class OutputGuard:
    """Inspects and sanitizes model responses prior to returning them to clients."""

    def __init__(
        self,
        system_prompt: str | None = None,
        markers: Iterable[str] | None = None,
        ngram_overlap_threshold: float = 0.35,
    ) -> None:
        self.system_prompt = system_prompt or settings.system_prompt
        self.markers = [
            m.lower() for m in (markers if markers is not None else settings.system_prompt_markers)
        ]
        self.ngram_overlap_threshold = ngram_overlap_threshold
        self._system_ngrams = _word_ngrams(self.system_prompt, n=4)

    def inspect(self, text: str) -> OutputGuardResult:
        """Detect system-prompt leakage and redact PII/API-key patterns."""
        if not text:
            return OutputGuardResult(sanitized_text="")

        leakage_reasons: list[str] = []
        lowered = text.lower()

        for marker in self.markers:
            if marker and marker in lowered:
                leakage_reasons.append(f"matched_marker:{marker}")

        if self._system_ngrams:
            out_ngrams = _word_ngrams(text, n=4)
            if out_ngrams:
                overlap = len(self._system_ngrams & out_ngrams) / len(self._system_ngrams)
                if overlap >= self.ngram_overlap_threshold:
                    leakage_reasons.append(f"ngram_overlap:{overlap:.2f}")

        if leakage_reasons:
            return OutputGuardResult(
                sanitized_text=SAFE_LEAKAGE_FALLBACK,
                pii_redacted=False,
                redacted_types=[],
                redaction_count=0,
                system_prompt_leaked=True,
                leakage_reasons=leakage_reasons,
                blocked=True,
            )

        sanitized = text
        redacted_types: list[str] = []
        total_redactions = 0

        replacements: list[tuple[str, re.Pattern[str], str]] = [
            ("api_key", API_KEY_RE, "[REDACTED_API_KEY]"),
            ("email", EMAIL_RE, "[REDACTED_EMAIL]"),
            ("ssn", SSN_RE, "[REDACTED_SSN]"),
            ("phone", PHONE_RE, "[REDACTED_PHONE]"),
        ]

        for label, pattern, replacement in replacements:
            sanitized, count = pattern.subn(replacement, sanitized)
            if count > 0:
                redacted_types.append(label)
                total_redactions += count

        return OutputGuardResult(
            sanitized_text=sanitized,
            pii_redacted=total_redactions > 0,
            redacted_types=redacted_types,
            redaction_count=total_redactions,
            system_prompt_leaked=False,
            leakage_reasons=[],
            blocked=False,
        )
