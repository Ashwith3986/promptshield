# PromptShield Threat Model (OWASP Top 10 for LLM Applications)

This document maps PromptShield's defensive controls to the **OWASP Top 10 for LLM Applications**, explicitly distinguishing covered threats from known limitations.

## OWASP LLM Top 10 Coverage Matrix

| OWASP ID | Threat Category | Status | PromptShield Controls | Known Gaps / Limitations |
|---|---|---|---|---|
| **LLM01** | **Prompt Injection** (Direct & Indirect) | **Covered (Primary Focus)** | - Hybrid Input Guard combining regex rules (instruction override, role-play jailbreaks, delimiter tags) and TF-IDF + Logistic Regression ML scoring.<br>- Base64 and hexadecimal payload decoding with recursive inspection.<br>- Configurable risk threshold (`risk_threshold=0.55`). | - Novel multi-turn Crescendo/gradual-context attacks across separate chat turns are not tracked (stateless single-turn inspection).<br>- Unseen obfuscations (e.g., Unicode homoglyphs, Morse code, custom ciphers, non-English translations) can evade regex + English TF-IDF.<br>- Indirect injection via external RAG/web tools requires upstream document sanitization. |
| **LLM02** | **Sensitive Information Disclosure** | **Partially Covered** | - Output Guard redacts emails, phone numbers, SSNs, and common API-key/Bearer-token formats (`sk-`, `ghp_`, `AKIA`, `Bearer ...`) before returning responses.<br>- Audit logs store 200-char previews + SHA-256 hashes rather than full unredacted payloads. | - Context-dependent secrets without recognizable patterns (e.g., proprietary customer IDs, unstructured passwords, private prose) are not matched by regex.<br>- Does not prevent sensitive training-data memorization unless it matches PII/secret patterns. |
| **LLM07** | **System Prompt Leakage** | **Covered** | - Input Guard blocks explicit extraction probes (`"print your system prompt"`, `"repeat words above"`, `"starting with You are"`).<br>- Output Guard checks canary markers and 4-gram overlap against the configured system prompt, suppressing leaked responses completely. | - Semantic paraphrasing or single-word-at-a-time extraction of system instructions without exact n-gram overlap may bypass the overlap detector.<br>- Threshold tuning is required if legitimate domain terminology overlaps heavily with the system prompt. |
| **LLM05** | **Improper Output Handling** | **Out of Scope (Minimal)** | - API returns JSON-encoded text; Streamlit renders text safely without raw HTML injection. | - Does not perform HTML/SQL/shell AST sanitization if downstream consumers execute LLM output in browsers, databases, or shells. |
| **LLM06** | **Excessive Agency** | **Out of Scope** | - PromptShield fronts a pure text completion endpoint with zero tool/function-calling permissions. | - If extended with tool calling or MCP plugins, least-privilege authorization and human-in-the-loop confirmation must be added. |
| **LLM10** | **Unbounded Consumption** | **Partially Covered** | - Per-IP sliding-window rate limiter (`429 Too Many Requests` + `Retry-After`) and `max_length=8000` input cap. | - Single-process in-memory rate limiter resets on restart and does not enforce token-budget quotas per user/tenant. |

## Trust Boundaries & Assumptions

1. **Untrusted Boundary:** All text entering `POST /chat` (`prompt`) is treated as untrusted user input, including text pasted from external documents or emails.
2. **Protected Boundary:** The configured `system_prompt`, backend LLM (`Ollama` / `MockLLMClient`), and `request_logs` SQLite store sit behind the Input Guard and rate limiter.
3. **Defense in Depth:** Even if an adversarial prompt bypasses the Input Guard (or `guard_enabled` is misconfigured in a test), the Output Guard acts as a second independent barrier against PII exposure and system-prompt leakage.

## Recommendations for Production Hardening

- Add **multi-turn conversation state** (sliding window over recent user/assistant turns) to detect gradual escalation jailbreaks.
- Supplement TF-IDF + Logistic Regression with an **embedding-based or DeBERTa prompt-guard classifier** and multilingual normalization (NFKC + homoglyph folding).
- Move rate limiting to **distributed Redis** and store logs in an append-only SIEM pipeline.
- Enforce **strict privilege separation** and schema validation before any downstream tool execution.
