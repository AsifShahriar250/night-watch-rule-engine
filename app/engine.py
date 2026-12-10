import asyncio
import copy
import json
from typing import Any, Dict, List, Optional, Set, Tuple
from fastapi.responses import JSONResponse

from app.features import (
    MONEY_IN_TYPES,
    MONEY_TYPES,
    OUTGOING_TYPES,
    compute_fact,
    parse_ts,
)
from app.rule_compiler import compile_ruleset, eval_condition

VALID_EVENT_TYPES = {
    "ANALYST_VERDICT",
    "BENEFICIARY_ADD",
    "BILL_PAY",
    "CARD_TXN",
    "DEVICE_CHANGE",
    "LOGIN",
    "MFS_CASHOUT",
    "PASSWORD_RESET",
    "REMITTANCE_IN",
    "RULES_UPDATE",
    "SALARY_CREDIT",
    "SESSION_END",
    "SESSION_START",
    "SIM_SWAP",
    "TRANSFER",
}

REQUIRED_FIELDS_BY_TYPE: Dict[str, List[str]] = {
    "ANALYST_VERDICT": ["ref_seq", "verdict"],
    "BENEFICIARY_ADD": ["customer", "beneficiary"],
    "BILL_PAY": ["customer", "account_id", "amount", "biller_category"],
    "CARD_TXN": ["customer", "account_id", "amount", "card_id", "merchant", "entry_mode"],
    "DEVICE_CHANGE": ["customer", "old_device_id", "new_device_id"],
    "LOGIN": ["customer", "device_id", "geo", "success"],
    "MFS_CASHOUT": ["customer", "account_id", "amount", "agent_id", "geo"],
    "PASSWORD_RESET": ["customer", "device_id", "method"],
    "REMITTANCE_IN": ["customer", "account_id", "amount", "source_country"],
    "RULES_UPDATE": ["rules"],
    "SALARY_CREDIT": ["customer", "account_id", "amount", "source"],
    "SESSION_END": [],
    "SESSION_START": ["config"],
    "SIM_SWAP": ["customer"],
    "TRANSFER": ["customer", "account_id", "amount", "rail", "device_id", "geo", "counterparty"],
}

VALID_RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
VALID_ENTRY_MODES = {"ONLINE", "POS"}
VALID_VERDICTS = {"FRAUD", "LEGIT"}


def err_resp(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code})


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_event_basic(event: Any) -> Optional[JSONResponse]:
    if not isinstance(event, dict):
        return err_resp(400, "MALFORMED_JSON")

    for req in ("session_id", "seq", "type", "ts", "received_at"):
        if req not in event or event[req] is None:
            return err_resp(400, "MISSING_FIELD")

    if not isinstance(event["session_id"], str) or not event["session_id"]:
        return err_resp(400, "INVALID_FIELD")
    if isinstance(event["seq"], bool) or not isinstance(event["seq"], int) or event["seq"] < 1:
        return err_resp(400, "INVALID_FIELD")
    if not isinstance(event["type"], str) or event["type"] not in VALID_EVENT_TYPES:
        return err_resp(400, "UNKNOWN_TYPE")

    try:
        parse_ts(event["ts"])
        parse_ts(event["received_at"])
    except Exception:
        return err_resp(400, "INVALID_FIELD")

    etype = event["type"]
    for rf in REQUIRED_FIELDS_BY_TYPE[etype]:
        if rf not in event or event[rf] is None:
            return err_resp(400, "MISSING_FIELD")

    if etype in MONEY_TYPES:
        if not isinstance(event["account_id"], str):
            return err_resp(400, "INVALID_FIELD")
        amt = event["amount"]
        if isinstance(amt, bool) or not isinstance(amt, int) or amt <= 0:
            return err_resp(400, "INVALID_FIELD")

    if etype == "TRANSFER":
        if event["rail"] not in VALID_RAILS:
            return err_resp(400, "INVALID_FIELD")
        cp = event["counterparty"]
        if not isinstance(cp, dict):
            return err_resp(400, "INVALID_FIELD")
        for cpf in ("account_id", "bank", "name"):
            if cpf not in cp or cp[cpf] is None:
                return err_resp(400, "MISSING_FIELD")
        if "first_seen" not in cp:
            return err_resp(400, "MISSING_FIELD")

    if etype == "CARD_TXN":
        if event["entry_mode"] not in VALID_ENTRY_MODES:
            return err_resp(400, "INVALID_FIELD")

    if etype == "LOGIN":
        if not isinstance(event["success"], bool):
            return err_resp(400, "INVALID_FIELD")

    if etype == "ANALYST_VERDICT":
        if isinstance(event["ref_seq"], bool) or not isinstance(event["ref_seq"], int):
            return err_resp(400, "INVALID_FIELD")
        if event["verdict"] not in VALID_VERDICTS:
            return err_resp(400, "INVALID_FIELD")

    return None


class NightSession:
    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.cond = asyncio.Condition()
        self.next_seq: int = 1
        self.stored: Dict[int, Tuple[str, int, Dict[str, Any]]] = {}  # seq -> (payload_str, status, body)
        self.history: List[Dict[str, Any]] = []
        self.accounts: Dict[str, Dict[str, Any]] = {}  # account_id -> {customer_id, balance, frozen}
        self.hold_capacity_per_hour: int = 0
        self.gap_timeout_ms: int = 1500
        self.holds_used_by_hour: Dict[Tuple[Any, int], int] = {}  # (date, hour) -> count
        self.open_holds: Dict[int, Dict[str, Any]] = {}  # ref_seq -> hold info
        self.confirmed_fraud_payees: Set[str] = set()
        self.ruleset: Dict[str, Any] = {
            "version": "",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [],
        }

    def check_account_valid(self, event: Dict[str, Any]) -> bool:
        etype = event["type"]
        if etype in MONEY_TYPES:
            acc = event.get("account_id")
            if acc not in self.accounts:
                return False
            if etype == "TRANSFER" and event.get("rail") == "INTERNAL":
                cp_acc = event["counterparty"].get("account_id")
                if cp_acc not in self.accounts:
                    return False
        return True

    def execute_now(self, event: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        etype = event["type"]
        seq = event["seq"]

        if etype == "SESSION_START":
            cfg = event["config"]
            self.hold_capacity_per_hour = int(cfg.get("hold_capacity_per_hour", 0))
            self.gap_timeout_ms = int(cfg.get("gap_timeout_ms", 1500))
            for acc in cfg.get("accounts", []):
                self.accounts[acc["account_id"]] = {
                    "customer_id": acc["customer_id"],
                    "balance": int(acc["balance"]),
                    "frozen": False,
                }
            self.history.append(event)
            try:
                self.ruleset = compile_ruleset(cfg["rules"])
            except Exception:
                self.ruleset = {
                    "version": cfg.get("rules", {}).get("version", ""),
                    "default": cfg.get("rules", {}).get("default", {"decision": "APPROVE", "reason": "NONE"}),
                    "rules": [],
                }
                return 422, {"error": "COMPILATION_FAILED"}
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if etype == "RULES_UPDATE":
            self.history.append(event)
            try:
                self.ruleset = compile_ruleset(event["rules"])
            except Exception:
                return 422, {"error": "COMPILATION_FAILED"}
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if etype == "ANALYST_VERDICT":
            ref_seq = event["ref_seq"]
            verdict = event["verdict"]
            # Check if ref_seq was a TRANSFER (even if not HOLD, FRAUD confirms payee)
            for past in self.history:
                if past.get("seq") == ref_seq and past.get("type") == "TRANSFER" and verdict == "FRAUD":
                    cp_acc = past.get("counterparty", {}).get("account_id")
                    if cp_acc:
                        self.confirmed_fraud_payees.add(cp_acc)
                    break

            if ref_seq in self.open_holds:
                hold_info = self.open_holds.pop(ref_seq)
                src_acc = hold_info["account_id"]
                amt = hold_info["amount"]
                if verdict == "FRAUD":
                    # Return reserved funds to sender
                    self.accounts[src_acc]["balance"] += amt
                elif verdict == "LEGIT":
                    # Capture debit; if INTERNAL transfer, credit receiver now
                    if hold_info.get("is_internal") and hold_info.get("cp_account_id"):
                        self.accounts[hold_info["cp_account_id"]]["balance"] += amt

            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if etype not in MONEY_TYPES:
            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        # Money events pipeline (Problem Statement §10.2)
        acc_id = event["account_id"]
        amt = int(event["amount"])
        acc_obj = self.accounts[acc_id]

        # Step 1: Money coming in
        if etype in MONEY_IN_TYPES:
            acc_obj["balance"] += amt
            self.history.append(event)
            return 200, {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc_obj["balance"],
                "explanation": f"Approved incoming {etype} of {amt} Taka.",
            }

        # Step 2: Frozen account
        if acc_obj["frozen"]:
            self.history.append(event)
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc_obj["balance"],
                "explanation": "Declined because account is frozen.",
            }

        # Step 3: Funds check
        if acc_obj["balance"] < amt:
            self.history.append(event)
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc_obj["balance"],
                "explanation": "Declined due to insufficient funds.",
            }

        # Step 4: Rule engine
        all_needed_facts: Set[str] = set()
        for rule in self.ruleset["rules"]:
            all_needed_facts.update(rule["needed_facts"])

        computed_facts: Dict[str, Any] = {}
        for fname in sorted(all_needed_facts):
            computed_facts[fname] = compute_fact(
                fname,
                event,
                self.history,
                acc_obj["balance"],
                self.confirmed_fraud_payees,
            )

        # Also evaluate any event.* fields read by rules without echoing them in facts
        eval_env = dict(computed_facts)
        for rule in self.ruleset["rules"]:
            self._populate_event_fields(rule["when"], event, eval_env)

        matched_rules: List[str] = []
        reason_codes: List[str] = []
        final_decision: Optional[str] = None
        should_freeze = False

        for rule in self.ruleset["rules"]:
            if eval_condition(rule["when"], eval_env):
                matched_rules.append(rule["id"])
                r_dec = rule["then"]["decision"]
                r_res = rule["then"]["reason"]
                if r_res not in reason_codes:
                    reason_codes.append(r_res)
                if final_decision is None:
                    final_decision = r_dec
                elif r_dec == "DECLINE":
                    final_decision = "DECLINE"
                elif r_dec == "HOLD" and final_decision == "APPROVE":
                    final_decision = "HOLD"

                if r_dec == "DECLINE" and rule["then"].get("freeze"):
                    should_freeze = True

                if rule["stop"]:
                    break

        if not matched_rules:
            default_obj = self.ruleset["default"]
            final_decision = default_obj["decision"]
            reason_codes = [default_obj["reason"]]
        else:
            # Filter NONE if real fraud reasons matched
            non_none = [c for c in reason_codes if c != "NONE"]
            reason_codes = non_none if non_none else ["NONE"]

        # Step 5: Hold capacity
        cur_ts = parse_ts(event["ts"])
        hour_key = (cur_ts.date(), cur_ts.hour)
        if final_decision == "HOLD":
            used = self.holds_used_by_hour.get(hour_key, 0)
            if used >= self.hold_capacity_per_hour:
                final_decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_used_by_hour[hour_key] = used + 1

        # Step 6: Freeze
        actions: List[Dict[str, str]] = []
        if final_decision == "DECLINE" and should_freeze:
            acc_obj["frozen"] = True
            actions = [{"type": "FREEZE", "account_id": acc_id}]

        # Step 7: Apply and store
        is_internal = etype == "TRANSFER" and event.get("rail") == "INTERNAL"
        cp_acc = event.get("counterparty", {}).get("account_id") if etype == "TRANSFER" else None

        if final_decision == "APPROVE":
            acc_obj["balance"] -= amt
            if is_internal and cp_acc in self.accounts:
                self.accounts[cp_acc]["balance"] += amt
        elif final_decision == "HOLD":
            acc_obj["balance"] -= amt
            self.open_holds[seq] = {
                "account_id": acc_id,
                "amount": amt,
                "is_internal": is_internal,
                "cp_account_id": cp_acc,
            }

        self.history.append(event)

        facts_str = ", ".join(f"{k}={json.dumps(v)}" for k, v in computed_facts.items())
        explanation = f"{final_decision} by {matched_rules or ['DEFAULT']} ({','.join(reason_codes)}); facts: {facts_str}."

        return 200, {
            "decision": final_decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": acc_obj["balance"],
            "facts": computed_facts,
            "explanation": explanation,
        }

    def _populate_event_fields(self, cond: Dict[str, Any], event: Dict[str, Any], env: Dict[str, Any]) -> None:
        if "all" in cond:
            for c in cond["all"]:
                self._populate_event_fields(c, event, env)
        elif "any" in cond:
            for c in cond["any"]:
                self._populate_event_fields(c, event, env)
        elif "not" in cond:
            self._populate_event_fields(cond["not"], event, env)
        elif "fact" in cond:
            f = cond["fact"]
            if f.startswith("event.") and f not in env:
                env[f] = compute_fact(f, event, self.history, None, self.confirmed_fraud_payees)


class EngineManager:
    def __init__(self) -> None:
        self.sessions: Dict[str, NightSession] = {}
        self.global_lock = asyncio.Lock()

    async def handle_event(self, event: Any) -> JSONResponse:
        basic_err = validate_event_basic(event)
        if basic_err is not None:
            return basic_err

        sid = event["session_id"]
        seq = event["seq"]
        etype = event["type"]
        payload_sig = canonical_json(event)

        async with self.global_lock:
            if etype == "SESSION_START":
                if sid not in self.sessions:
                    self.sessions[sid] = NightSession(sid)
            if sid not in self.sessions:
                return err_resp(400, "UNKNOWN_SESSION")
            sess = self.sessions[sid]

        async with sess.cond:
            # 1. Duplicate check (idempotency even after rules change)
            if seq in sess.stored:
                prev_sig, prev_status, prev_body = sess.stored[seq]
                if prev_sig != payload_sig:
                    return err_resp(409, "PAYLOAD_MISMATCH")
                return JSONResponse(status_code=prev_status, content=copy.deepcopy(prev_body))

            # 2. Stale seq check
            if seq < sess.next_seq:
                return err_resp(409, "STALE_SEQ")

            # 3. Account existence check (invalid 400 does not take seq turn)
            if not sess.check_account_valid(event):
                return err_resp(400, "UNKNOWN_ACCOUNT")

            # 4. Out-of-order wait loop up to gap_timeout_ms
            if seq > sess.next_seq:
                timeout_sec = sess.gap_timeout_ms / 1000.0
                loop = asyncio.get_running_loop()
                deadline = loop.time() + timeout_sec
                while seq > sess.next_seq:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        # Gap timed out: skip missing slots
                        sess.next_seq = seq
                        sess.cond.notify_all()
                        break
                    try:
                        await asyncio.wait_for(sess.cond.wait(), timeout=remaining)
                    except asyncio.TimeoutError:
                        if seq > sess.next_seq:
                            sess.next_seq = seq
                            sess.cond.notify_all()
                        break

                # Re-check duplicate / stale after waking
                if seq in sess.stored:
                    prev_sig, prev_status, prev_body = sess.stored[seq]
                    if prev_sig != payload_sig:
                        return err_resp(409, "PAYLOAD_MISMATCH")
                    return JSONResponse(status_code=prev_status, content=copy.deepcopy(prev_body))
                if seq < sess.next_seq:
                    return err_resp(409, "STALE_SEQ")

            # 5. Execute in order
            status, body = sess.execute_now(event)
            sess.stored[seq] = (payload_sig, status, copy.deepcopy(body))
            sess.next_seq = seq + 1
            sess.cond.notify_all()
            return JSONResponse(status_code=status, content=body)
