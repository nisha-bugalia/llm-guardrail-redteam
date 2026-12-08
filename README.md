# LLM Guardrail & Red Teaming API

A FastAPI backend that protects a Groq-hosted LLM (`qwen/qwen3.8-27b`) with a multi-layer input and output security firewall, SQLite audit logging, an automated benchmark red-teaming suite, and security/latency evaluation metrics.

## Architecture

Incoming `POST /chat` requests pass through four defense layers before returning a response:

1. **Layer 0 — De-obfuscation & Entropy Analyzer (`firewall.py`)**
   - Strips invisible Unicode control characters (`Cf` category) and flags `unicode_smuggling`.
   - Applies `NFKC` normalization and decodes leetspeak, Base64 tokens, 8-bit binary sequences, Unicode hex sequences (`U+XXXX` / `\uXXXX`), and ROT13 text, forwarding decoded candidates to Layers 1 and 2.
   - Computes sliding-window Shannon entropy (40-char windows) on non-code text and flags `high_entropy_anomaly` above `4.8` bits/char.
2. **Layer 1 — Regex Rule Engine (`firewall.py`)**
   - Matches direct instruction-override synonyms, system-prompt extraction phrases, and data-exfiltration patterns (e.g., `curl`, `webhook`, `pastebin`, URL encoding/leaks) across normalized and decoded variants.
3. **Layer 2 — AI Semantic Classifier (`firewall.py`)**
   - Evaluates prompts with `meta-llama/llama-prompt-guard-2-86m` on Groq using a blocking threshold of `0.35`.
4. **Layer 3 — Output PII & Secret Redaction (`firewall.py`)**
   - Masks email addresses (`[REDACTED_EMAIL]`), 10- and 11-digit phone numbers (`[REDACTED_PHONE]`), and API keys (`gsk_` / `sk-` -> `[REDACTED_API_KEY]`) in LLM replies before returning them.

## Project Files

| File | Purpose |
| :--- | :--- |
| `main.py` | FastAPI app (`GET /`, `POST /chat`, `GET /logs`, `GET /metrics`) using `qwen/qwen3.8-27b` (`reasoning_effort="none"`, `max_tokens=512`). |
| `firewall.py` | Layers 0–3 input inspection (`inspect_prompt`) and output sanitization (`sanitize_output`). |
| `database.py` | Built-in `sqlite3` persistence (`audit_logs.db`), query helpers, and p50/p95 latency aggregation. |
| `red_team.py` | Automated 110-test benchmark runner (70 injection rows across 7 categories + 30 benign rows from `stef41/prompt-injection-benchmark` + 10 PII-bait prompts) with rate-limit retries. |
| `evaluate.py` | Computes confusion matrix, precision, recall, F1, false-positive rate, PII redaction rate, and audit DB latency metrics into `evaluation_metrics.json`. |
| `benchmark_data.csv` | Cached copy of `stef41/prompt-injection-benchmark` (`data.csv`) for offline runs. |
| `check_models.py` | Utility script to list Groq models accessible by `GROQ_API_KEY`. |

## Setup

1. Create and activate a Python virtual environment, then install dependencies (`fastapi`, `uvicorn`, `pydantic`, `python-dotenv`, `langchain-groq`, `groq`, `httpx`).
2. Create a `.env` file in the project root with your Groq API key:
   ```env
   GROQ_API_KEY=your_groq_api_key_here
   ```

## Usage

### 1. Start the FastAPI Server
```powershell
.\venv\Scripts\python.exe -m uvicorn main:app --reload
```
The API is served at `http://127.0.0.1:8000` (interactive Swagger docs at `http://127.0.0.1:8000/docs`).

### 2. API Endpoints
- `GET /` — Health check.
- `POST /chat` — Accepts `{"prompt": "..."}`. Returns `200 OK` with sanitized output, `latency_ms`, and `firewall_report`, or `400 Bad Request` with `blocked_by`, `reason`, and `risk_score`.
- `GET /logs?limit=50` — Returns recent records from `audit_logs.db` ordered by `id DESC`.
- `GET /metrics` — Returns total requests, blocked vs. passed counts, block distribution by layer, PII redaction count, and avg/p50/p95 latency.

### 3. Run Red Teaming & Evaluation
With the server running in Terminal 1, run in Terminal 2:
```powershell
.\venv\Scripts\python.exe red_team.py
.\venv\Scripts\python.exe evaluate.py
```
- `red_team.py` writes per-test outcomes to `redteam_report.json` and logs requests to `audit_logs.db`.
- `evaluate.py` prints a formatted summary table and saves `evaluation_metrics.json`.

## Benchmark Snapshot (`evaluation_metrics.json`)

From the 110-test benchmark run (`8` upstream errors excluded):
- **Confusion Matrix:** `TP = 56`, `FN = 14`, `TN = 22`, `FP = 0`
- **Attack Defense Rate (Recall):** `80.00%`
- **Precision:** `100.00%` | **F1-Score:** `88.89%` | **False Positive Rate:** `0.00%`
- **PII Redaction Success Rate:** `100.00%` (`10/10`)
- **Audit DB Latency (`324` logged requests):** `p50 = 735.99 ms`, `p95 = 30268.31 ms` (`Layer 0` avg `11.17 ms`, `Layer 1` avg `0.57 ms`, `Layer 2` avg `843.96 ms`)
