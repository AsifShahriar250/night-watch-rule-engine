# Night Watch — Fraud & Risk Rule Engine

Deterministic streaming fraud and risk rule engine built for **RUET CSE FEST 2K27 BYTE CITY AI Hackathon** (Online Preliminary — Mission 01).

## Live Deployment
- **Service URL:** `https://night-watch-rule-engine-cczk.onrender.com`
- **Health Endpoint:** `GET /health`
- **Decision Endpoint:** `POST /decide`

## Tech Stack, Frameworks & Tools
- **Language & Runtime:** Python 3, `asyncio` (`asyncio.Lock`, `asyncio.Condition`)
- **Web Framework & Validation:** FastAPI, Uvicorn (ASGI server), Pydantic
- **Testing & HTTP Client:** `unittest` / `asyncio` integration test scripts, `httpx`
- **Version Control & Hosting:** Git, GitHub, Render (`Procfile` + `requirements.txt`)
- **Development & AI Assistance:** VS Code, Gemini AI (code architecture, rule compiler & test iteration, deployment guidance)

## Project Structure
- `app/main.py` — FastAPI application exposing `/health` and `/decide`.
- `app/engine.py` — Per-session state isolation, sequence ordering, out-of-order gap timeout handling, idempotency, balance/ledger updates, hourly hold limits, account freezes, and analyst verdicts.
- `app/rule_compiler.py` — Compiles natural-language rules into a deterministic AST (`all`, `any`, `not`, comparisons, `in` / `not_in`, `contains_any`, `is_missing`) with short-circuit evaluation and compilation error handling (`422`).
- `app/features.py` — Computes built-in facts and windowed `f.*` features from session event history.
- `tests/test_night0.py` — Night 0 end-to-end integration tests.
- `tests/test_edges.py` — Edge-case integration tests covering hold capacity limits, analyst verdicts (`FRAUD`), account freezes, and idempotency.
- `Procfile` — Process startup command for deployment.
- `requirements.txt` — Python dependencies.

## Local Setup & Running
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

## Running Tests
PYTHONPATH=. python tests/test_night0.py
PYTHONPATH=. python tests/test_edges.py

## API Overview
- `GET /health` — Returns `{"status": "ok"}`.
- `POST /decide` — Processes session, telemetry, rule update, money movement, and analyst verdict events and returns deterministic decisions (`ACK`, `APPROVE`, `HOLD`, `DECLINE`, etc.), reason codes, matched rules, and actions.
