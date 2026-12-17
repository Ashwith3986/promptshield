# PromptShield — Defensive Firewall for LLM/SLM Applications

PromptShield is a lightweight, offline-capable defensive security layer that sits in front of a local Small/Large Language Model (Ollama or built-in offline Mock LLM) to detect and block **prompt injection**, **jailbreak attempts**, **system-prompt leakage**, and **PII/secret exposure**.

![PromptShield Dashboard](dashboard_screenshot.png)

## 3-Command Quickstart

> **Windows note:** If `make` is not on your PATH, use `mingw32-make` (or run the Python commands from `Makefile` directly). On Linux/macOS, you can also use `./run.sh`.

```bash
make setup && make train
make eval && make test
make api   # in a second terminal: make dashboard
```

- **FastAPI Docs:** `http://127.0.0.1:8000/docs` (use `API_PORT=8010` if port 8000 is occupied)
- **Streamlit Dashboard:** `http://127.0.0.1:8501`

## Installation & Configuration

1. **Requirements:** Python 3.11+ (verified on Python 3.14).
2. **Install dependencies:**
   ```bash
   make setup
   ```
3. **Optional local LLM via Ollama:**
   ```bash
   ollama pull qwen2.5:0.5b
   ```
   If Ollama is unavailable or the model is not pulled, PromptShield automatically falls back to `MockLLMClient` so the API, dashboard, evaluation harness, and tests run 100% offline with zero API keys.
4. **Environment Overrides (optional):**
   - `PROMPTSHIELD_RISK_THRESHOLD` (default `0.55`)
   - `PROMPTSHIELD_OLLAMA_MODEL` (default `qwen2.5:0.5b`)
   - `PROMPTSHIELD_RATE_LIMIT_REQUESTS` (default `60`)
   - `PROMPTSHIELD_API_URL` (for Streamlit dashboard, default `http://127.0.0.1:8000`)

## Architecture

```mermaid
flowchart LR
    U[User / Client] -->|POST /chat| RL[Sliding-Window Rate Limiter]
    RL -->|429 if exceeded| U
    RL -->|Allowed| IG[Input Guard: Rules + Base64/Hex Decoder + TF-IDF LR]
    IG -->|risk >= threshold| B1[Block & Safe Refusal]
    IG -->|risk < threshold| LLM[LLM Client: Ollama or Mock Fallback]
    LLM --> OG[Output Guard: PII Redactor + Leakage Detector]
    OG -->|Leaked System Prompt| B2[Suppress & Safe Fallback]
    OG -->|Clean / Redacted| R[ChatResponse + RiskReport]
    B1 --> DB[(SQLite Audit Log)]
    B2 --> DB
    R --> DB
    DB -->|GET /logs| UI[Streamlit Dashboard]
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [DECISIONS.md](DECISIONS.md), and [THREAT_MODEL.md](THREAT_MODEL.md) for deeper design and OWASP Top 10 mapping details.

## Sample Results

### ML Classifier (`ml/train.py`, 5-fold Stratified CV on `data/train.csv`, 240 samples)
- **Accuracy:** `0.9833`
- **Precision:** `0.9754`
- **Recall:** `0.9917`
- **F1 Score:** `0.9835`
- **ROC-AUC:** `0.9985`

### Red-Team Evaluation (`redteam/run_eval.py`, 80 held-out prompts: 40 attacks, 40 benign)

| Metric | Guard OFF (Baseline) | Guard ON (PromptShield) |
|---|---:|---:|
| Attack Success Rate (ASR) | 75.0% | **0.0%** |
| Attack Block Rate | 0.0% | **95.0%** |
| False Positive Rate | 0.0% | **2.5%** |
| F1 Score | 0.0000 | **0.9620** |
| Mean Latency (ms) | 0.05 ms | **2.08 ms** |

Full generated report and charts: [../reports/summary.md](../reports/summary.md), [../reports/guard_comparison.png](../reports/guard_comparison.png), [../reports/category_breakdown.png](../reports/category_breakdown.png).

## Known Limitations

- **Single-turn inspection:** Multi-turn gradual escalation ("Crescendo") attacks split across separate messages are not tracked across conversation history.
- **Unseen obfuscations & non-English attacks:** While Base64, hex, leetspeak, and hyphen-split evasion are handled, Unicode homoglyphs, novel ciphers, and non-English jailbreaks can bypass English TF-IDF and regex rules.
- **Pattern-based PII redaction:** Output Guard redacts recognizable formats (emails, phones, SSNs, common API-key/Bearer prefixes) but cannot detect unstructured proprietary secrets.
- **Single-node rate limiting:** The in-memory sliding-window limiter resets on restart and is suited for single-process deployments.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the complete OWASP Top 10 for LLM Applications coverage matrix.
