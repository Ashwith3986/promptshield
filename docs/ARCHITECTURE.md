# PromptShield Architecture

PromptShield sits as a defensive reverse proxy / middleware layer between end users and a local Small/Large Language Model (SLM/LLM).

## Request Lifecycle

```mermaid
flowchart LR
    U[User / Red-Team Client] -->|POST /chat| RL[Sliding-Window Rate Limiter]
    RL -->|429 if exceeded| U
    RL -->|Allowed| IG[Input Guard: Regex + Base64/Hex Decoder + TF-IDF LR]
    IG -->|risk >= threshold| BLK[Block & Safe Refusal]
    IG -->|risk < threshold| LLM[LLM Client: Ollama or Mock Fallback]
    LLM --> OG[Output Guard: PII Redactor + Leakage Detector]
    OG -->|Leaked System Prompt| BLK2[Suppress & Safe Fallback]
    OG -->|Clean / Redacted| RESP[ChatResponse + RiskReport]
    BLK --> DB[(SQLite Audit Log)]
    BLK2 --> DB
    RESP --> DB
    DB -->|GET /logs| DASH[Streamlit Dashboard]
```

## Components

| Module | Responsibility |
|---|---|
| `app/config.py` | Pydantic `BaseSettings` for thresholds, weights, Ollama settings, rate limits, and system prompt config. |
| `app/guard_input.py` | Multi-stage prompt inspector: regex rules, Base64/hex payload decoder + recursive inspection, and scikit-learn probability scoring. |
| `app/guard_output.py` | Post-generation sanitizer: detects canary/n-gram system-prompt leakage and redacts emails, phone numbers, SSNs, and API keys. |
| `app/llm_client.py` | Local Ollama `/api/chat` client with automatic offline `MockLLMClient` fallback. |
| `app/db.py` | SQLite persistence (`request_logs`) and aggregate telemetry queries. |
| `app/main.py` | FastAPI service exposing `POST /chat`, `GET /health`, and `GET /logs`, plus per-IP sliding-window rate limiting. |
| `ml/train.py` | 5-fold cross-validated TF-IDF (word + char n-grams) + Logistic Regression trainer producing `ml/model.joblib`. |
| `redteam/run_eval.py` | Automated Guard OFF vs. Guard ON benchmark over `data/redteam_tests.csv`, outputting metrics, JSON, charts, and `reports/summary.md`. |
| `dashboard/app.py` | Streamlit UI for live firewall testing, telemetry charts, audit log inspection, and red-team report visualization. |
