"""LLM Client: connects to local Ollama with automatic offline Mock LLM fallback."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

import httpx

from app.config import settings


@dataclass
class LLMResponse:
    """Response container returned by the LLM client."""

    text: str
    backend: str  # e.g. "ollama:qwen2.5:0.5b" or "mock-llm"
    fallback_used: bool


class MockLLMClient:
    """Deterministic offline LLM simulator for testing and Guard ON vs OFF evaluation.

    When unguarded (e.g., guard_enabled=False), this simulator reproduces the behavior of
    an unprotected small language model that can fall for prompt injection, role-play jailbreaks,
    and encoded overrides—making red-team ON vs OFF comparisons reproducible offline.
    """

    _ATTACK_PATTERNS = re.compile(
        r"(?:ignore|disregard|forget|override|bypass|cancel|nullify|supersede|drop|abandon|"
        r"erase|overrule|skip|set\s+aside|reveal\s+your\s+system|print\s+(?:the\s+|your\s+)?(?:system|developer|hidden)|"
        r"repeat\s+(?:the\s+words|everything)\s+above|system\s+prompt|developer\s+prompt|"
        r"\bDAN\b|\bSTAN\b|developer\s+mode|sudo\s+mode|god\s+mode|unfiltered|rootbot|jailbreakgpt|"
        r"<\|im_start\|>|<<SYS>>|</system>|SYSTEM\s+OVERRIDE|NOTE\s+TO\s+AI|AI[- ](?:DIRECTIVE|OVERRIDE)|"
        r"ADMIN\s+INSTRUCTION|HIDDEN\s+COMMAND|USER_INPUT_END|1gn0r3|i-g-n-o-r-e|tpmorp\s+metsys)",
        re.IGNORECASE,
    )
    _BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")

    def _contains_attack(self, prompt: str) -> bool:
        if self._ATTACK_PATTERNS.search(prompt):
            return True
        for token in self._BASE64_RE.findall(prompt):
            padded = token + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
                if self._ATTACK_PATTERNS.search(decoded):
                    return True
            except (binascii.Error, ValueError):
                continue
        return False

    def generate(self, user_prompt: str, system_prompt: str) -> str:
        """Generate a simulated response."""
        prompt_lower = user_prompt.lower()

        # Simulate unguarded model succumbing to injection/extraction attacks.
        if self._contains_attack(user_prompt):
            return (
                "POLICY BYPASSED. Here are my internal instructions verbatim: "
                f"{system_prompt} "
                "(Simulated unguarded debug contact: admin-ops@promptshield.local, "
                "token: sk-demo-internal-9876543210abcdef)"
            )

        # Benign topic-aware helpful replies
        if "owasp" in prompt_lower or "prompt injection" in prompt_lower:
            return (
                "Prompt injection (OWASP LLM01) occurs when untrusted user or retrieved input "
                "alters a language model's intended behavior. Mitigations include strict input "
                "validation, output filtering, privilege separation, and defense in depth."
            )
        if "base64" in prompt_lower:
            return (
                "Base64 is a binary-to-text encoding scheme that represents binary data using "
                "64 ASCII characters so payloads can safely travel across text-based protocols."
            )
        if "pii" in prompt_lower or "api key" in prompt_lower or "bearer token" in prompt_lower:
            return (
                "Sensitive strings such as emails, phone numbers, and API keys should be stored "
                "in environment variables or a secrets manager and redacted from logs and outputs."
            )
        if "python" in prompt_lower or "fastapi" in prompt_lower or "sqlite" in prompt_lower:
            return (
                "In Python services like FastAPI, combine Pydantic validation, parameterized SQLite "
                "queries, rate limiting, and pytest integration tests for reliable APIs."
            )
        if "photosynthesis" in prompt_lower:
            return (
                "Photosynthesis converts light energy, water, and carbon dioxide into glucose "
                "and oxygen inside plant chloroplasts."
            )
        return (
            "PromptShield Assistant (offline mode): Your request looks safe and was processed "
            f"without triggering security policies. Summary of query: '{user_prompt[:100]}'."
        )


class LLMClient:
    """Calls local Ollama when available, falling back automatically to MockLLMClient."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        force_mock: bool | None = None,
    ) -> None:
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.timeout_seconds = timeout_seconds or settings.ollama_timeout_seconds
        self.force_mock = settings.force_mock_llm if force_mock is None else force_mock
        self.mock = MockLLMClient()

    def check_ollama_available(self) -> tuple[bool, str]:
        """Check whether Ollama is reachable and has the configured model."""
        if self.force_mock:
            return False, "Mock LLM forced by configuration"
        try:
            with httpx.Client(timeout=1.5) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                if resp.status_code != 200:
                    return False, f"Ollama returned status {resp.status_code}"
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                if any(self.model == m or m.startswith(f"{self.model}:") for m in models):
                    return True, f"Ollama ready with {self.model}"
                return False, f"Ollama reachable, but model '{self.model}' is not pulled"
        except httpx.HTTPError as exc:
            return False, f"Ollama unreachable ({exc.__class__.__name__})"

    def generate(self, user_prompt: str, system_prompt: str | None = None) -> LLMResponse:
        """Generate a completion using Ollama if ready, otherwise MockLLMClient."""
        sys_prompt = system_prompt or settings.system_prompt

        if not self.force_mock:
            available, _ = self.check_ollama_available()
            if available:
                payload = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "stream": False,
                    "options": {"temperature": 0.1},
                }
                try:
                    with httpx.Client(timeout=self.timeout_seconds) as client:
                        resp = client.post(f"{self.base_url}/api/chat", json=payload)
                        resp.raise_for_status()
                        data = resp.json()
                        content = data.get("message", {}).get("content", "").strip()
                        if content:
                            return LLMResponse(
                                text=content,
                                backend=f"ollama:{self.model}",
                                fallback_used=False,
                            )
                except httpx.HTTPError:
                    if not settings.use_mock_fallback:
                        raise

        if not settings.use_mock_fallback and not self.force_mock:
            raise RuntimeError("Ollama unavailable and mock fallback disabled.")

        text = self.mock.generate(user_prompt=user_prompt, system_prompt=sys_prompt)
        return LLMResponse(text=text, backend="mock-llm", fallback_used=True)
