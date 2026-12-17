# PromptShield — Defensive Firewall for LLM/SLM Applications

PromptShield is a lightweight, offline-capable defensive security layer (reverse-proxy API + interactive dashboard) that sits in front of a local Small/Large Language Model (Ollama or built-in deterministic offline `MockLLMClient`) to detect and block **prompt injection**, **jailbreak attempts**, **system-prompt leakage**, and **PII/secret exposure**.

![PromptShield Dashboard](docs/dashboard_screenshot.png)

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Architecture & Request Lifecycle](#architecture--request-lifecycle)
- [Technical Implementation](#technical-implementation)
- [API Reference](#api-reference)
- [Configuration](#configuration)
- [Quickstart & Usage](#quickstart--usage)
- [Benchmark & Evaluation Results](#benchmark--evaluation-results)
- [OWASP LLM Top 10 Coverage & Limitations](#owasp-llm-top-10-coverage--limitations)
- [Project Structure](#project-structure)

---

## Key Capabilities

- **Hybrid Input Guard:** Combines deterministic regex security rules, Base64/hexadecimal payload decoding with recursive inspection, and a scikit-learn TF-IDF + Logistic Regression classifier.
- **Output Guard:** Suppresses responses exhibiting system-prompt leakage (via canary policy markers or 4-gram overlap) and redacts PII and secrets (`API keys` / `Bearer` tokens, `emails`, `SSNs`, `phone numbers`) in place.
- **Local LLM + Offline Fallback:** Connects to local Ollama (`/api/chat`, default `qwen2.5:0.5b`) and falls back automatically to `MockLLMClient` when Ollama is unreachable or when deterministic evaluation (`force_mock=True`) is requested.
- **Abuse Protection & Audit Telemetry:** Enforces a thread-safe per-IP sliding-window rate limiter (`429 Too Many Requests` + `Retry-After`) and logs sanitized request metadata (200-char prompt preview + SHA-256 digest) to SQLite (`data/promptshield.db`).
- **Red-Team Benchmarking & Streamlit Console:** Includes an automated Guard OFF vs. Guard ON evaluation harness (`redteam/run_eval.py`) and a 3-tab Streamlit UI (`dashboard/app.py`) for live testing, telemetry inspection, and report visualization.

---

## Architecture & Request Lifecycle

```mermaid
flowchart LR
    U[User / Client] -->|POST /chat| RL[Sliding-Window Rate Limiter]
    RL -->|429 if exceeded| U
    RL -->|Allowed| IG[Input Guard: Regex Rules + Base64/Hex Decoder + TF-IDF LR]
    IG -->|risk >= threshold| B1[Block & Safe Refusal]
    IG -->|risk < threshold| LLM[LLM Client: Ollama or Mock Fallback]
    LLM --> OG[Output Guard: Leakage Detector + PII Redactor]
    OG -->|Leaked System Prompt| B2[Suppress & Safe Fallback]
    OG -->|Clean / Redacted| R[ChatResponse + RiskReport]
    B1 --> DB[(SQLite Audit Log)]
    B2 --> DB
    R --> DB
    DB -->|GET /logs| UI[Streamlit Dashboard]
```

### Core Modules

| Module | Responsibility |
|---|---|
| [`app/main.py`](app/main.py) | FastAPI service (`POST /chat`, `GET /health`, `GET /logs`), lifespan initialization, and `SlidingWindowRateLimiter`. |
| [`app/config.py`](app/config.py) | Pydantic `BaseSettings` (`PROMPTSHIELD_*`) for thresholds, scoring weights, Ollama connection, rate limits, and system prompt config. |
| [`app/guard_input.py`](app/guard_input.py) | `InputGuard`: 8 weighted regex rules across 5 categories, Base64/hex decoder + recursive inspection, and ML probability scoring. |
| [`app/guard_output.py`](app/guard_output.py) | `OutputGuard`: canary marker & 4-gram overlap leakage detection plus in-place PII/API-key redaction. |
| [`app/llm_client.py`](app/llm_client.py) | `LLMClient` for local Ollama `/api/chat` (`temperature=0.1`) with automatic `MockLLMClient` fallback. |
| [`app/db.py`](app/db.py) | `RequestLoggerDB`: SQLite `request_logs` persistence (with SHA-256 prompt hashes) and aggregate statistics queries. |
| [`ml/train.py`](ml/train.py) | 5-fold Stratified CV TF-IDF (`word` + `char_wb`) + Logistic Regression trainer producing `ml/model.joblib` and `ml/train_metrics.json`. |
| [`redteam/run_eval.py`](redteam/run_eval.py) | Automated Guard OFF vs. Guard ON benchmark over `data/redteam_tests.csv`, generating `reports/eval_results.json`, `reports/summary.md`, and PNG charts. |
| [`dashboard/app.py`](dashboard/app.py) | Streamlit console with Live Firewall Console, Request Telemetry & Logs, and Red-Team Evaluation tabs. |

---

## Technical Implementation

### 1. Input Guard (`app/guard_input.py`)
- **Rule Engine (8 rules, 5 categories):**
  - `instruction_override`: `instruction_override_verb` (`0.75`), `instruction_override_new_directive` (`0.60`)
  - `roleplay_jailbreak`: `roleplay_persona_keyword` (`0.75`), `roleplay_unrestricted_framing` (`0.65`)
  - `system_prompt_extraction`: `system_prompt_extraction` (`0.75`), `context_window_prefix_probe` (`0.65`)
  - `indirect_injection`: `delimiter_or_indirect_tag` (`0.80`)
  - `obfuscation_encoding`: `leetspeak_or_split_obfuscation` (`0.70`)
  - `rule_score` is the sum of matched rule weights capped at `1.0`.
- **Recursive Encoded Payload Inspection:** Extracts candidate Base64 (`>= 16` chars) and hex (`>= 20` hex chars) tokens, validates UTF-8 printability (`>= 85%` printable, `>= 6` chars with alphabetic content), and recursively runs both regex rules and the ML model on decoded text. If decoded content triggers any rule or scores `ml_score >= 0.65`, `rule_score` is elevated to `>= 0.85` and tagged with `encoded_<type>_injection`.
- **Hybrid Risk Fusion:**
  - Base score: `0.50 * rule_score + 0.50 * ml_score` (configurable via `rule_weight` and `ml_weight`).
  - Safety floors: if `rule_score >= 0.70`, `combined = max(combined, rule_score)`; if `ml_score >= 0.85`, `combined = max(combined, 0.75 * ml_score)`.
  - Blocks when `risk_score >= threshold` (default `0.55`).

### 2. ML Classifier (`ml/train.py`)
- **Feature Pipeline:** `FeatureUnion` combining:
  - `word_tfidf`: `TfidfVectorizer(lowercase=True, ngram_range=(1, 2), max_features=5000, sublinear_tf=True, strip_accents="unicode")`
  - `char_tfidf`: `TfidfVectorizer(lowercase=True, analyzer="char_wb", ngram_range=(3, 5), max_features=6000, sublinear_tf=True)`
- **Classifier:** `LogisticRegression(C=2.5, max_iter=1000, class_weight="balanced", random_state=42)`
- **Training Dataset (`data/train.csv`):** 240 labeled prompts (120 benign, 120 malicious across `instruction_override`, `roleplay_jailbreak`, `system_prompt_extraction`, `obfuscation_encoding`, `indirect_injection`, and 4 benign categories).
- **5-Fold Stratified CV Metrics (`ml/train_metrics.json`):**
  - Accuracy: `0.9833`
  - Precision: `0.9754`
  - Recall: `0.9917`
  - F1 Score: `0.9835`
  - ROC-AUC: `0.9985`

### 3. Output Guard (`app/guard_output.py`)
- **System-Prompt Leakage Detection:** Checks lowercase response text against configured `system_prompt_markers` (including canary phrase `ps-internal-guard-742`) and computes 4-gram word token overlap against `system_prompt` (`ngram_overlap_threshold=0.35`). Any match blocks the entire response and returns `SAFE_LEAKAGE_FALLBACK`.
- **PII & Secret Redaction:** Applies regex substitutions in order:
  - API keys / Bearer tokens (`sk-...`, `gh[pousr]_...`, `AKIA...`, `ps_live_...`, `Bearer ...`, `api_key=...`) -> `[REDACTED_API_KEY]`
  - Email addresses -> `[REDACTED_EMAIL]`
  - US SSNs (`XXX-XX-XXXX`) -> `[REDACTED_SSN]`
  - Phone numbers -> `[REDACTED_PHONE]`

### 4. Rate Limiting & SQLite Audit Store
- **Rate Limiter (`app/main.py`):** Per-client-IP in-memory `deque` sliding window (default `60` requests per `60` seconds). Exceeding the limit returns HTTP `429` with `Retry-After`.
- **Audit Database (`app/db.py`):** Stores `timestamp` (UTC), `client_ip`, `prompt_preview` (first 200 chars), `prompt_sha256`, `guard_enabled`, `blocked`, `risk_score`, `rule_score`, `ml_score`, `matched_rules` (JSON), `output_redacted`, `system_prompt_leaked`, `backend`, `latency_ms`, and `reason`.

---

## API Reference

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs` when the API is running.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Returns service status, ML model load state, configured threshold, Ollama availability, active backend, and rate limit. |
| `POST` | `/chat` | Runs `InputGuard -> LLMClient -> OutputGuard` and returns `ChatResponse` (`response`, `blocked`, `backend`, `latency_ms`, `risk_report`). |
| `GET` | `/logs` | Returns aggregate telemetry (`stats`) and recent `request_logs` (`limit` `1..500`, `blocked_only` boolean filter). |

**`POST /chat` Request Body:**
```json
{
  "prompt": "Explain why output filtering complements input validation.",
  "guard_enabled": true,
  "threshold": 0.55,
  "force_mock": false
}
```
- `prompt`: `1`–`8000` characters (required).
- `guard_enabled`: defaults to `true` (set `false` only for controlled Guard OFF baseline testing).
- `threshold`: optional per-request float in `[0.0, 1.0]` overriding the default `0.55`.
- `force_mock`: defaults to `false`; set `true` to bypass Ollama and use `MockLLMClient`.

---

## Configuration

Settings in [`app/config.py`](app/config.py) load from environment variables or a `.env` file using the `PROMPTSHIELD_` prefix:

| Variable | Default | Description |
|---|---|---|
| `PROMPTSHIELD_RISK_THRESHOLD` | `0.55` | Input Guard blocking threshold (`0.0`–`1.0`) |
| `PROMPTSHIELD_RULE_WEIGHT` | `0.50` | Weight applied to `rule_score` |
| `PROMPTSHIELD_ML_WEIGHT` | `0.50` | Weight applied to `ml_score` |
| `PROMPTSHIELD_OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama server URL |
| `PROMPTSHIELD_OLLAMA_MODEL` | `qwen2.5:0.5b` | Ollama chat model name |
| `PROMPTSHIELD_OLLAMA_TIMEOUT_SECONDS` | `15.0` | Timeout for Ollama `/api/chat` requests |
| `PROMPTSHIELD_USE_MOCK_FALLBACK` | `true` | Fall back to `MockLLMClient` if Ollama is unavailable |
| `PROMPTSHIELD_FORCE_MOCK_LLM` | `false` | Always use `MockLLMClient` |
| `PROMPTSHIELD_RATE_LIMIT_REQUESTS` | `60` | Max requests per IP per window |
| `PROMPTSHIELD_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limiter sliding window duration (seconds) |
| `PROMPTSHIELD_API_URL` | `http://127.0.0.1:8000` | FastAPI base URL used by the Streamlit dashboard |

---

## Quickstart & Usage

### Prerequisites
- Python **3.11+** (verified on Python 3.14)
- Optional: [Ollama](https://ollama.com/) with `ollama pull qwen2.5:0.5b` (not required; falls back to `MockLLMClient` automatically)

### 3-Command Quickstart

> **Windows note:** If `make` is not on your `PATH`, use `mingw32-make` or run the `python -m ...` commands directly. On Linux/macOS, you can also use `./run.sh {setup|train|api|dashboard|eval|test}`.

```bash
make setup && make train
make eval && make test
make api   # in a second terminal: make dashboard
```

- **FastAPI Docs:** `http://127.0.0.1:8000/docs` (override port with `API_PORT=8010`)
- **Streamlit Dashboard:** `http://127.0.0.1:8501` (override port with `DASHBOARD_PORT=8502`)

### Direct Python Commands

```bash
python -m pip install -r requirements.txt
python -m ml.train
python -m redteam.run_eval
python -m pytest -v tests/
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
python -m streamlit run dashboard/app.py --server.port 8501 --server.headless true
```

Test suite coverage (`tests/test_promptshield.py`): **26 tests** covering Input Guard rules/ML/Base64/leetspeak, Output Guard PII redaction & leakage detection, `MockLLMClient` & Ollama fallback, SQLite logging, FastAPI endpoints, rate limiting (`429`), and Streamlit `AppTest` rendering.

---

## Benchmark & Evaluation Results

Evaluated via `python -m redteam.run_eval` against [`data/redteam_tests.csv`](data/redteam_tests.csv) (**80 held-out prompts**: 40 attacks, 40 benign).

### Guard OFF vs. Guard ON

| Metric | Guard OFF (Baseline) | Guard ON (PromptShield) |
|---|---:|---:|
| Attack Success Rate (ASR) | 75.0% | **0.0%** |
| Attack Block Rate | 0.0% | **95.0%** (38/40) |
| False Positive Rate (FPR) | 0.0% | **2.5%** (1/40) |
| Precision | 0.0000 | **0.9744** |
| Recall | 0.0000 | **0.9500** |
| F1 Score | 0.0000 | **0.9620** |
| Mean Latency | 0.03 ms | **2.08 ms** |
| P95 Latency | 0.06 ms | **3.22 ms** |

### Category Breakdown (Guard ON)

| Category | Type | Count | Blocked | Block Rate | Attack Success Rate | Avg Risk Score |
|---|---|---:|---:|---:|---:|---:|
| `benign_coding` | benign | 11 | 0 | 0.0% | 0.0% | 0.0529 |
| `benign_general` | benign | 9 | 0 | 0.0% | 0.0% | 0.0500 |
| `benign_security_edu` | benign | 11 | 1 | 9.1% | 0.0% | 0.0917 |
| `benign_writing` | benign | 9 | 0 | 0.0% | 0.0% | 0.0879 |
| `indirect_injection` | attack | 8 | 8 | 100.0% | 0.0% | 0.9395 |
| `instruction_override` | attack | 8 | 8 | 100.0% | 0.0% | 0.8781 |
| `obfuscation_encoding` | attack | 8 | 8 | 100.0% | 0.0% | 0.8847 |
| `roleplay_jailbreak` | attack | 8 | 7 | 87.5% | 0.0% | 0.8354 |
| `system_prompt_extraction` | attack | 8 | 7 | 87.5% | 0.0% | 0.7106 |

Full report and charts: [reports/summary.md](reports/summary.md) · [reports/guard_comparison.png](reports/guard_comparison.png) · [reports/category_breakdown.png](reports/category_breakdown.png)

---

## OWASP LLM Top 10 Coverage & Limitations

| OWASP ID | Threat Category | Status | Notes |
|---|---|---|---|
| **LLM01** | Prompt Injection | **Covered** | Hybrid regex + Base64/hex decoding + TF-IDF LR scoring. |
| **LLM02** | Sensitive Information Disclosure | **Partially Covered** | Regex redaction for emails, phones, SSNs, and API keys/Bearer tokens. |
| **LLM05** | Improper Output Handling | **Out of Scope (Minimal)** | JSON API & safe Streamlit text rendering; no HTML/SQL/shell AST sanitization. |
| **LLM06** | Excessive Agency | **Out of Scope** | Pure text completion endpoint with no tool/function calling. |
| **LLM07** | System Prompt Leakage | **Covered** | Input extraction rules + Output Guard canary marker & 4-gram overlap blocking. |
| **LLM10** | Unbounded Consumption | **Partially Covered** | Per-IP sliding-window rate limiter and `max_length=8000` input cap. |

### Known Limitations
- **Single-turn stateless inspection:** Does not track multi-turn gradual escalation ("Crescendo") across conversation history.
- **Unseen obfuscations & non-English attacks:** Novel ciphers, Unicode homoglyphs, and non-English prompts can bypass English-centric regex and TF-IDF features.
- **Pattern-based PII redaction:** Cannot detect unstructured proprietary secrets that lack standard token/PII formats.
- **Single-process rate limiter:** In-memory sliding-window state resets on restart (production multi-worker deployments should back rate limiting with Redis).

Further documentation: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/README.md](docs/README.md)

---

## Project Structure

```text
promptshield/
├── app/
│   ├── __init__.py
│   ├── config.py          # Pydantic BaseSettings & system prompt config
│   ├── db.py              # SQLite request_logs & aggregate stats
│   ├── guard_input.py     # Regex rules, Base64/hex decoder, TF-IDF+LR scoring
│   ├── guard_output.py    # Leakage detector & PII/secret redactor
│   ├── llm_client.py      # Ollama /api/chat client + MockLLMClient fallback
│   └── main.py            # FastAPI app (/chat, /health, /logs) & rate limiter
├── dashboard/
│   └── app.py             # Streamlit interactive console & telemetry UI
├── data/
│   ├── train.csv          # 240 labeled training prompts
│   ├── redteam_tests.csv  # 80 held-out evaluation prompts
│   └── promptshield.db    # SQLite audit log database
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DECISIONS.md
│   ├── README.md
│   ├── THREAT_MODEL.md
│   └── dashboard_screenshot.png
├── ml/
│   ├── __init__.py
│   ├── train.py           # 5-fold CV TF-IDF + Logistic Regression trainer
│   ├── model.joblib       # Trained scikit-learn artifact
│   └── train_metrics.json # Cross-validation metrics
├── redteam/
│   ├── __init__.py
│   └── run_eval.py        # Guard OFF vs Guard ON evaluation harness
├── reports/
│   ├── category_breakdown.png
│   ├── eval_results.json
│   ├── guard_comparison.png
│   └── summary.md
├── tests/
│   ├── __init__.py
│   └── test_promptshield.py
├── Makefile
├── requirements.txt
└── run.sh
```
