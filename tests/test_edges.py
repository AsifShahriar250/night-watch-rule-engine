import asyncio
import httpx
from app.main import app


async def run_edge_tests():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Start session with 1 hold capacity per hour and custom rules
        r1 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 1,
            "type": "SESSION_START",
            "ts": "2026-06-01T10:00:00+06:00",
            "received_at": "2026-06-01T10:00:00.010+06:00",
            "config": {
                "hold_capacity_per_hour": 1,
                "gap_timeout_ms": 1500,
                "accounts": [
                    {"account_id": "A1", "customer_id": "C1", "balance": 100000},
                    {"account_id": "A2", "customer_id": "C2", "balance": 20000},
                ],
                "rules": {
                    "version": "v1",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [
                        {
                            "id": "R-MULE-MEMO",
                            "priority": 10,
                            "enabled": True,
                            "text": 'If the memo contains any of these, ignoring case: "commission", "agent fee", then hold it as mule activity, and don\'t check any further rules.'
                        },
                        {
                            "id": "R-FRAUD-PAYEE",
                            "priority": 20,
                            "enabled": True,
                            "text": "If the payee is a confirmed fraudster, then decline it as mule activity, freeze the account, and don't check any further rules."
                        }
                    ]
                }
            }
        })
        assert r1.status_code == 200

        # 2. First HOLD in hour 10 -> succeeds
        r2 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 2,
            "type": "TRANSFER",
            "ts": "2026-06-01T10:05:00+06:00",
            "received_at": "2026-06-01T10:05:00.010+06:00",
            "customer": {"id": "C1"},
            "account_id": "A1",
            "amount": 5000,
            "rail": "NPSB",
            "device_id": "D1",
            "geo": "Dhaka",
            "memo": "Agent Fee payment",
            "counterparty": {"account_id": "CP9", "bank": "BRAC", "name": "Fraudster X", "first_seen": None}
        })
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["decision"] == "HOLD"
        assert b2["balance_after"] == 95000

        # 3. Second HOLD in same hour 10 -> exceeds capacity -> degrades to APPROVE with HOLD_CAPACITY_EXCEEDED
        r3 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 3,
            "type": "TRANSFER",
            "ts": "2026-06-01T10:10:00+06:00",
            "received_at": "2026-06-01T10:10:00.010+06:00",
            "customer": {"id": "C1"},
            "account_id": "A1",
            "amount": 1000,
            "rail": "NPSB",
            "device_id": "D1",
            "geo": "Dhaka",
            "memo": "commission split",
            "counterparty": {"account_id": "CP8", "bank": "DBBL", "name": "Other", "first_seen": None}
        })
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["decision"] == "APPROVE"
        assert b3["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert b3["balance_after"] == 94000

        # 4. Analyst verdict FRAUD on seq=2 -> refunds 5000 to A1 AND marks CP9 as confirmed fraudster
        r4 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 4,
            "type": "ANALYST_VERDICT",
            "ts": "2026-06-01T10:15:00+06:00",
            "received_at": "2026-06-01T10:15:00.010+06:00",
            "ref_seq": 2,
            "verdict": "FRAUD"
        })
        assert r4.status_code == 200

        # 5. Transfer to CP9 with clean memo -> hits R-FRAUD-PAYEE -> DECLINE + FREEZE
        r5 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 5,
            "type": "TRANSFER",
            "ts": "2026-06-01T10:20:00+06:00",
            "received_at": "2026-06-01T10:20:00.010+06:00",
            "customer": {"id": "C1"},
            "account_id": "A1",
            "amount": 2000,
            "rail": "NPSB",
            "device_id": "D1",
            "geo": "Dhaka",
            "memo": "hello",
            "counterparty": {"account_id": "CP9", "bank": "BRAC", "name": "Fraudster X", "first_seen": None}
        })
        assert r5.status_code == 200
        b5 = r5.json()
        assert b5["decision"] == "DECLINE"
        assert b5["actions"] == [{"type": "FREEZE", "account_id": "A1"}]
        assert b5["balance_after"] == 99000  # 94000 + 5000 refund

        # 6. Next transfer from frozen A1 -> ACCOUNT_FROZEN without running rules
        r6 = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 6,
            "type": "TRANSFER",
            "ts": "2026-06-01T10:25:00+06:00",
            "received_at": "2026-06-01T10:25:00.010+06:00",
            "customer": {"id": "C1"},
            "account_id": "A1",
            "amount": 100,
            "rail": "NPSB",
            "device_id": "D1",
            "geo": "Dhaka",
            "memo": "ok",
            "counterparty": {"account_id": "CP7", "bank": "DBBL", "name": "Clean", "first_seen": None}
        })
        assert r6.status_code == 200
        assert r6.json()["reason_codes"] == ["ACCOUNT_FROZEN"]

        # 7. Duplicate seq=2 -> exact same response (idempotent)
        r2_dup = await client.post("/decide", json={
            "session_id": "s_edge",
            "seq": 2,
            "type": "TRANSFER",
            "ts": "2026-06-01T10:05:00+06:00",
            "received_at": "2026-06-01T10:05:00.010+06:00",
            "customer": {"id": "C1"},
            "account_id": "A1",
            "amount": 5000,
            "rail": "NPSB",
            "device_id": "D1",
            "geo": "Dhaka",
            "memo": "Agent Fee payment",
            "counterparty": {"account_id": "CP9", "bank": "BRAC", "name": "Fraudster X", "first_seen": None}
        })
        assert r2_dup.status_code == 200
        assert r2_dup.json() == b2

    print("ALL EDGE TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_edge_tests())
