from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from app.engine import EngineManager, err_resp

app = FastAPI(title="Night Watch Rule Engine")
manager = EngineManager()


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return err_resp(400, "MALFORMED_JSON")
    return await manager.handle_event(payload)
