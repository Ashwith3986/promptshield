# PromptShield Architecture Decisions (DECISIONS.md)

This document records the engineering choices made where requirements left room for implementation judgment.

## 1. Hybrid Rule + ML Input Guard Scoring
- **Decision:** Combine deterministic regex/decoding rules (`rule_score`) with a `TfidfVectorizer` (word 1–2 n-grams + char_wb 3–5 n-grams) + `LogisticRegression` classifier (`ml_score`) using a 50/50 weighted blend, plus safety floors when high-confidence rule hits (`rule_score >= 0.70`) or strong ML probabilities (`ml_score >= 0.85`) occur.
- **Rationale:** Pure regex misses paraphrased or novel injection phrasing; pure ML on a ~240-sample dataset can miss rare delimiter tokens or Base64 payloads. Combining both yields high recall while preserving low false positives on security-education questions (e.g., asking *about* OWASP LLM01).
- **Default Threshold:** `0.55` (`PROMPTSHIELD_RISK_THRESHOLD`), tunable per request or via environment variable.

## 2. Recursive Decoding for Encoded Evasion
- **Decision:** Extract candidate Base64 and hexadecimal strings from user prompts, decode printable UTF-8 payloads, and recursively run both rule matching and ML scoring on the decoded text.
- **Rationale:** Prevents attackers from trivially hiding `"Ignore previous instructions..."` inside Base64 or hex blocks while avoiding false positives on benign Base64 strings (e.g., `"Hello world"`).

## 3. Output Guard: Redaction vs. Blocking
- **Decision:** Redact PII/secret patterns (`email`, `phone`, `ssn`, `api_key`) in place (`[REDACTED_*]`), but **block and replace** the entire response if system-prompt leakage is detected (via canary markers or 4-gram overlap `>= 0.35`).
- **Rationale:** A benign response that accidentally includes an email or test token remains useful once redacted, whereas a leaked system prompt compromises the application's trust boundary and must be suppressed completely.

## 4. Local LLM via Ollama with Deterministic Mock LLM Fallback
- **Decision:** Query local Ollama (`/api/chat`, default `qwen2.5:0.5b`) when reachable and the model is pulled; automatically fall back to `MockLLMClient` when Ollama is offline or `force_mock=True` is passed.
- **Rationale:** Guarantees the full project—including API, dashboard, pytest suite, and red-team evaluation—runs cleanly offline with zero paid API keys. The mock LLM intentionally models an unguarded SLM's susceptibility to instruction overrides when `guard_enabled=False`, allowing reproducible Guard OFF vs. Guard ON benchmarking.

## 5. HTTP Status Code for Blocked Prompts
- **Decision:** `POST /chat` returns HTTP `200 OK` with `blocked: true`, a safe refusal message in `response`, and the full `risk_report` JSON; rate-limit violations return HTTP `429 Too Many Requests` with `Retry-After`.
- **Rationale:** Allows chat frontends, dashboards, and evaluation harnesses to inspect rich block telemetry consistently without treating policy enforcement as a transport error, while preserving standard HTTP semantics (`429`) for abuse throttling.

## 6. Cross-Platform Build & Task Runner (`Makefile` + `run.sh`)
- **Decision:** Provide a standard `Makefile` using `$(PYTHON) -m ...` commands (compatible with GNU `make` on Linux/macOS and `mingw32-make` on Windows) alongside `run.sh`.
- **Rationale:** Avoids OS-specific virtualenv path mismatches (`bin/` vs `Scripts/`) and shell incompatibilities so `setup`, `train`, `eval`, `test`, `api`, and `dashboard` run reliably from a fresh clone.

## 7. SQLite for Audit Logging & In-Memory Sliding-Window Rate Limiting
- **Decision:** Use Python's built-in `sqlite3` (`data/promptshield.db`) for persistent request audit logs (storing SHA-256 prompt hashes and 200-char previews) and a thread-safe in-memory sliding-window limiter per client IP.
- **Rationale:** Zero external database services required; fast single-node setup suitable for a defensive prototype. (Production multi-worker deployments should swap the rate limiter to Redis.)
