import asyncio
import json
from pathlib import Path
import httpx
from app.main import app


async def run_night0():
    data = json.loads(Path("tests/Night_Watch_Night_0.json").read_text(encoding="utf-8"))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        h = await client.get("/health")
        assert h.status_code == 200 and h.json() == {"status": "ok"}

        for i, d in enumerate(data["deliveries"]):
            res = await client.post("/decide", json=d["event"])
            assert res.status_code == d["status"], f"Delivery {i} status {res.status_code} != {d['status']}"
            got = res.json()
            exp = d["body"]
            for k in ("decision", "reason_codes", "matched_rules", "actions"):
                assert got.get(k) == exp.get(k), f"Delivery {i} mismatch on {k}: {got.get(k)} != {exp.get(k)}"
            if "balance_after" in exp:
                assert got.get("balance_after") == exp["balance_after"], f"Delivery {i} balance mismatch"
            if "facts" in exp:
                assert got.get("facts") == exp["facts"], f"Delivery {i} facts mismatch: {got.get('facts')} != {exp['facts']}"
            print(f"[PASS] seq={d['event']['seq']} type={d['event']['type']} -> {got['decision']}")

    print("ALL NIGHT 0 CHECKS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_night0())
