# Hollow Knight — Local Static Code Security Analyzer (MVP)

A local-first code security analysis MVP with a React + Vite frontend and FastAPI backend. It performs automated **static heuristic scanning** using Python `ast` checks and language-neutral regex patterns, produces a heuristic score with severity-ranked findings, and exports reports as JSON.

> **Scope note:** This is a **static heuristic demo** — it does not use AI/LLMs, does not persist reports, and is not a replacement for a commercial scanner or professional security audit.

## Live Demo
- Frontend deployment URL: https://hollow-knight-ash-416c.vercel.app *(requires a reachable backend configured via `VITE_API_URL`)*

## Stack
- **Frontend:** React 19 + Vite 8 (`lucide-react`)
- **Backend:** FastAPI + Python 3.10+ (`ast`, `re`, `uvicorn`, `python-multipart`)
- **Storage:** None — code is analyzed in memory only
- **External APIs / keys:** None

## Project Structure
```text
├── backend/
│   ├── .env.example
│   ├── main.py            # FastAPI server, AST + regex rules, scoring
│   ├── requirements.txt   # Pinned Python dependencies
│   └── test_main.py       # Pytest API & rule unit tests
└── frontend/
    ├── index.html
    ├── package.json       # Pinned frontend dependencies
    ├── package-lock.json
    ├── src.jsx            # Analyzer & report UI
    └── style.css
```

## Implemented Checks

| Scope | Rule ID | Check | Severity |
| --- | --- | --- | --- |
| Python AST | `PY-SYNTAX-001` | Syntax error preventing full AST analysis | Medium |
| Python AST | `PY-DYN-001` | `eval` / `exec` dynamic code execution | High |
| Python AST | `PY-DESER-001` | `pickle.load` / `pickle.loads` | High |
| Python AST | `PY-CMD-001` | `subprocess.*(..., shell=True)` | High |
| Python AST | `PY-TLS-001` | `requests.*(..., verify=False)` | High |
| Python AST / Regex | `PY-SECRET-001` / `PY-SECRET-002` | Hardcoded credential-like string literals *(deduplicated per line)* | High |
| Python Regex | `PY-SQL-001` | SQL assembled via concatenation / `%` / `.format()` | High |
| Python Regex | `PY-DEBUG-001` | `debug=True` | Medium |
| Python Regex | `PY-HASH-001` | `md5()` / `sha1()` usage | Medium |
| Generic Regex | `GEN-DYN-001` | `eval(` | High |
| Generic Regex | `GEN-XSS-001` | `innerHTML =` | High |
| Generic Regex | `GEN-SECRET-001` | Hardcoded credential-like literal | High |
| Generic Regex | `GEN-SQL-001` | SQL string interpolation / concatenation | High |
| Generic Regex | `GEN-HTTP-001` | Plain `http://` URL | Low |

## Run Locally

### 1. Backend
```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```
- Health check: `http://127.0.0.1:8000/api/health`
- Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`
- Rules summary: `http://127.0.0.1:8000/api/rules`

Optional environment variable:
- `ALLOWED_ORIGINS` — comma-separated list of additional CORS origins appended to the default allow-list (which already includes `https://hollow-knight-ash-416c.vercel.app`, `localhost:5173`, and `127.0.0.1:5173`).

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`. To point at a remote backend, create `frontend/.env` with:
```env
VITE_API_URL=https://your-backend-url
```

## API Endpoints
- `GET /` — service metadata
- `GET /api/health` — server health status
- `GET /api/rules` — list of implemented rule families
- `POST /api/analyze` — analyze JSON body `{ "code", "language", "filename" }` (max 200 KB)
- `POST /api/analyze-file` — analyze uploaded UTF-8 file (`multipart/form-data`, max 200 KB)

## Running Tests
From `backend/` (requires `pytest` and `httpx` installed alongside `requirements.txt`):
```bash
pytest -v
```

## Security & Limitations
- Do not paste real secrets or production source code into a public demo.
- No authentication or rate limiting is configured; keep the backend local or harden it before public exposure.
- Static heuristics produce false positives and false negatives, and the 0–100 score is **not** a CVSS score.
- Only Python receives AST-based checks; other languages use regex heuristics only.
- Note: The frontend reads uploaded files in the browser and posts JSON to `POST /api/analyze`; `POST /api/analyze-file` is available for direct API clients.
