# Night Watch — Fraud & Risk Rule Engine

Deterministic streaming fraud and risk rule engine built with **FastAPI** for **RUET CSE FEST 2K27 BYTE CITY AI Hackathon** (Online Preliminary — Mission 01).

## Live Deployment
- **Service URL:** `[https://night-watch-rule-engine-cczk.onrender.com](https://night-watch-rule-engine-cczk.onrender.com)`
- **Health Endpoint:** `GET /health`
- **Decision Endpoint:** `POST /decide`

## Project Structure
- `app/main.py` — FastAPI entry point exposing `/health` and `/decide`.
- `app/engine.py` — Per-session state isolation, `asyncio.Lock` / `asyncio.Condition` synchronization, sequence ordering, out-of-order gap handling, idempotency, balance/ledger updates, hourly hold limits, account freezes, and analyst verdicts.
- `app/rule_compiler.py` — Parses natural-language rules into a deterministic AST (`all`, `any`, `not`, comparisons, `in` / `not_in`, `contains_any`, `is_missing`) with short-circuit evaluation and compilation validation (`422` on invalid rules).
- `app/features.py` — Computes built-in facts and time-windowed `f.*` features across session history.
- `tests/test_night0.py` — Night 0 end-to-end integration test suite.
- `tests/test_edges.py` — Edge-case integration tests covering hold capacity limits, analyst verdicts (`FRAUD`), account freezes, and idempotency.
- `Procfile` — Process startup definition for cloud hosting.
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
- `GET /health` — Returns `{"status": "ok"}` when the service is healthy.
- `POST /decide` — Accepts session lifecycle, telemetry, rule updates, money movement, and analyst verdict events and returns deterministic decisions (`ACK`, `APPROVE`, `HOLD`, `DECLINE`, etc.), reason codes, matched rules, and actions.
