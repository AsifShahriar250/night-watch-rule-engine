import math
import unicodedata
from datetime import datetime, date
from typing import Any, Dict, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo

DHAKA_TZ = ZoneInfo("Asia/Dhaka")

OUTGOING_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_TYPES = OUTGOING_TYPES | MONEY_IN_TYPES


def parse_ts(ts_str: str) -> datetime:
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=DHAKA_TZ)
    return dt.astimezone(DHAKA_TZ)


def get_nested(obj: Any, path: str) -> Tuple[bool, Any]:
    """Returns (exists_and_not_none, value). Empty string is present."""
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
        if cur is None:
            return False, None
    return True, cur


def distinct_typed_count(values: List[Any]) -> int:
    """Counts distinct values where values of different JSON types differ (e.g. 1 vs '1' vs True)."""
    seen: Set[Tuple[type, Any]] = set()
    for v in values:
        if v is None:
            continue
        seen.add((type(v), v))
    return len(seen)


def whole_mins_between(earlier: datetime, later: datetime) -> int:
    diff_sec = (later - earlier).total_seconds()
    return int(math.floor(diff_sec / 60.0))


def in_window(past_ts: datetime, cur_ts: datetime, window_mins: int) -> bool:
    diff_sec = (cur_ts - past_ts).total_seconds()
    return 0 <= diff_sec <= window_mins * 60


def compute_fact(
    fact_name: str,
    event: Dict[str, Any],
    history: List[Dict[str, Any]],
    available_balance: Optional[int],
    confirmed_fraud_payees: Set[str],
) -> Any:
    etype = event.get("type")
    cur_ts = parse_ts(event["ts"])

    # 1. Event fields: event.<path>
    if fact_name.startswith("event."):
        ok, val = get_nested(event, fact_name[6:])
        return val if ok else None

    # 2. Built-in facts
    if fact_name == "account.balance":
        if etype not in OUTGOING_TYPES:
            return None
        return available_balance

    if fact_name == "txn.hour":
        if etype not in OUTGOING_TYPES:
            return None
        return cur_ts.hour

    if fact_name == "txn.geo_is_home":
        if etype not in OUTGOING_TYPES:
            return None
        ok_geo, geo = get_nested(event, "geo")
        ok_home, home = get_nested(event, "customer.home_geo")
        if not ok_geo or not ok_home:
            return None
        return type(geo) is str and type(home) is str and geo == home

    if fact_name == "txn.amount_pct_of_monthly_avg":
        if etype not in OUTGOING_TYPES:
            return None
        ok_amt, amt = get_nested(event, "amount")
        ok_avg, avg_out = get_nested(event, "customer.avg_monthly_out")
        if not ok_amt or not ok_avg:
            return None
        denom = max(1, int(avg_out))
        return (int(amt) * 100) // denom

    if fact_name == "counterparty.is_new":
        if etype != "TRANSFER":
            return None
        cp = event.get("counterparty")
        if not isinstance(cp, dict) or "first_seen" not in cp:
            return None
        return cp["first_seen"] is None

    if fact_name == "counterparty.first_seen_days":
        if etype != "TRANSFER":
            return None
        ok_fs, fs = get_nested(event, "counterparty.first_seen")
        if not ok_fs or not isinstance(fs, str):
            return None
        try:
            fs_date = date.fromisoformat(fs)
            return (cur_ts.date() - fs_date).days
        except ValueError:
            return None

    if fact_name == "counterparty.confirmed_fraud":
        if etype != "TRANSFER":
            return None
        ok_cp, cp_acc = get_nested(event, "counterparty.account_id")
        if not ok_cp:
            return None
        return cp_acc in confirmed_fraud_payees

    if fact_name == "counterparty.mins_since_beneficiary_add":
        if etype != "TRANSFER":
            return None
        ok_cust, cust_id = get_nested(event, "customer.id")
        ok_cp, cp_acc = get_nested(event, "counterparty.account_id")
        if not ok_cust or not ok_cp:
            return None
        latest_ts: Optional[datetime] = None
        for past in history:
            if past.get("type") == "BENEFICIARY_ADD":
                ok_pc, p_cust = get_nested(past, "customer.id")
                ok_pb, p_ben = get_nested(past, "beneficiary.account_id")
                if ok_pc and ok_pb and p_cust == cust_id and p_ben == cp_acc:
                    latest_ts = parse_ts(past["ts"])
        if latest_ts is None:
            return None
        return whole_mins_between(latest_ts, cur_ts)

    # 3. Features: f.<name>
    if not fact_name.startswith("f."):
        return None

    # Helper to get key from event
    ok_acc, acc_id = get_nested(event, "account_id")
    ok_cust, cust_id = get_nested(event, "customer.id")
    ok_card, card_id = get_nested(event, "card_id")
    ok_dev, dev_id = get_nested(event, "device_id")
    ok_cp_acc, cp_acc_id = get_nested(event, "counterparty.account_id")

    # f.agents_90m (inclusive, same account_id, MFS_CASHOUT, distinct agent_id)
    if fact_name == "f.agents_90m":
        if not ok_acc:
            return None
        vals = []
        for e in history:
            if e.get("type") == "MFS_CASHOUT":
                ok_ea, ea = get_nested(e, "account_id")
                ok_ag, ag = get_nested(e, "agent_id")
                if ok_ea and ea == acc_id and ok_ag and in_window(parse_ts(e["ts"]), cur_ts, 90):
                    vals.append(ag)
        if etype == "MFS_CASHOUT":
            ok_ag, ag = get_nested(event, "agent_id")
            if ok_ag:
                vals.append(ag)
        return distinct_typed_count(vals)

    # f.bills_20m (exclusive, same account_id, BILL_PAY)
    if fact_name == "f.bills_20m":
        if not ok_acc:
            return None
        cnt = 0
        for e in history:
            if e.get("type") == "BILL_PAY":
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id and in_window(parse_ts(e["ts"]), cur_ts, 20):
                    cnt += 1
        return cnt

    # f.card_30m, f.card_cnt_5m, f.card_count_10m, f.card_txn_15m (exclusive, same card_id, CARD_TXN)
    card_count_windows = {
        "f.card_30m": 30,
        "f.card_cnt_5m": 5,
        "f.card_count_10m": 10,
        "f.card_txn_15m": 15,
    }
    if fact_name in card_count_windows:
        if not ok_card:
            return None
        win = card_count_windows[fact_name]
        cnt = 0
        for e in history:
            if e.get("type") == "CARD_TXN":
                ok_ec, ec = get_nested(e, "card_id")
                if ok_ec and ec == card_id and in_window(parse_ts(e["ts"]), cur_ts, win):
                    cnt += 1
        return cnt

    # f.card_max_120m (inclusive, same card_id, CARD_TXN, missing if none)
    if fact_name == "f.card_max_120m":
        if not ok_card:
            return None
        amts = []
        for e in history:
            if e.get("type") == "CARD_TXN":
                ok_ec, ec = get_nested(e, "card_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ec and ec == card_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 120):
                    amts.append(am)
        if etype == "CARD_TXN":
            ok_am, am = get_nested(event, "amount")
            if ok_am and isinstance(am, int) and not isinstance(am, bool):
                amts.append(am)
        return max(amts) if amts else None

    # f.card_max_30m (exclusive, same card_id, CARD_TXN, missing if none)
    if fact_name == "f.card_max_30m":
        if not ok_card:
            return None
        amts = []
        for e in history:
            if e.get("type") == "CARD_TXN":
                ok_ec, ec = get_nested(e, "card_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ec and ec == card_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 30):
                    amts.append(am)
        return max(amts) if amts else None

    # f.cash_count_60m (exclusive, same customer.id, MFS_CASHOUT)
    if fact_name == "f.cash_count_60m":
        if not ok_cust:
            return None
        cnt = 0
        for e in history:
            if e.get("type") == "MFS_CASHOUT":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    cnt += 1
        return cnt

    # f.cash_max_45m (exclusive, same account_id, MFS_CASHOUT, missing if none)
    if fact_name == "f.cash_max_45m":
        if not ok_acc:
            return None
        amts = []
        for e in history:
            if e.get("type") == "MFS_CASHOUT":
                ok_ea, ea = get_nested(e, "account_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ea and ea == acc_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 45):
                    amts.append(am)
        return max(amts) if amts else None

    # f.cashouts_10m (exclusive, same account_id, MFS_CASHOUT)
    if fact_name == "f.cashouts_10m":
        if not ok_acc:
            return None
        cnt = 0
        for e in history:
            if e.get("type") == "MFS_CASHOUT":
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id and in_window(parse_ts(e["ts"]), cur_ts, 10):
                    cnt += 1
        return cnt

    # f.cp_senders_30m, f.senders_15m, f.senders_to_cp_60m (inclusive, same counterparty.account_id, TRANSFER, distinct account_id)
    cp_inc_windows = {
        "f.cp_senders_30m": 30,
        "f.senders_15m": 15,
        "f.senders_to_cp_60m": 60,
    }
    if fact_name in cp_inc_windows:
        if not ok_cp_acc:
            return None
        win = cp_inc_windows[fact_name]
        vals = []
        for e in history:
            if e.get("type") == "TRANSFER":
                ok_ecp, ecp = get_nested(e, "counterparty.account_id")
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ecp and ecp == cp_acc_id and ok_ea and in_window(parse_ts(e["ts"]), cur_ts, win):
                    vals.append(ea)
        if etype == "TRANSFER" and ok_acc:
            vals.append(acc_id)
        return distinct_typed_count(vals)

    # f.payers_60m (exclusive, same counterparty.account_id, TRANSFER, distinct account_id)
    if fact_name == "f.payers_60m":
        if not ok_cp_acc:
            return None
        vals = []
        for e in history:
            if e.get("type") == "TRANSFER":
                ok_ecp, ecp = get_nested(e, "counterparty.account_id")
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ecp and ecp == cp_acc_id and ok_ea and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    vals.append(ea)
        return distinct_typed_count(vals)

    # f.cust_amt_60m (exclusive, same customer.id, TRANSFER or LOGIN, sum of event.amount)
    if fact_name == "f.cust_amt_60m":
        if not ok_cust:
            return None
        total = 0
        for e in history:
            if e.get("type") in {"TRANSFER", "LOGIN"}:
                ok_ec, ec = get_nested(e, "customer.id")
                ok_am, am = get_nested(e, "amount")
                if ok_ec and ec == cust_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    total += am
        return total

    # f.dev_big_60m (exclusive, same device_id, TRANSFER or MFS_CASHOUT, amount >= 10000)
    if fact_name == "f.dev_big_60m":
        if not ok_dev:
            return None
        cnt = 0
        for e in history:
            if e.get("type") in {"TRANSFER", "MFS_CASHOUT"}:
                ok_ed, ed = get_nested(e, "device_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ed and ed == dev_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and am >= 10000 and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    cnt += 1
        return cnt

    # f.dev_fail_30m (exclusive, same device_id, LOGIN, success == False)
    if fact_name == "f.dev_fail_30m":
        if not ok_dev:
            return None
        cnt = 0
        for e in history:
            if e.get("type") == "LOGIN":
                ok_ed, ed = get_nested(e, "device_id")
                ok_sc, sc = get_nested(e, "success")
                if ok_ed and ed == dev_id and ok_sc and sc is False and in_window(parse_ts(e["ts"]), cur_ts, 30):
                    cnt += 1
        return cnt

    # f.dev_people_60m (exclusive, same device_id, LOGIN or TRANSFER, distinct customer.id)
    if fact_name == "f.dev_people_60m":
        if not ok_dev:
            return None
        vals = []
        for e in history:
            if e.get("type") in {"LOGIN", "TRANSFER"}:
                ok_ed, ed = get_nested(e, "device_id")
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ed and ed == dev_id and ok_ec and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    vals.append(ec)
        return distinct_typed_count(vals)

    # f.devices_60m (exclusive, same customer.id, LOGIN, distinct device_id)
    if fact_name == "f.devices_60m":
        if not ok_cust:
            return None
        vals = []
        for e in history:
            if e.get("type") == "LOGIN":
                ok_ec, ec = get_nested(e, "customer.id")
                ok_ed, ed = get_nested(e, "device_id")
                if ok_ec and ec == cust_id and ok_ed and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    vals.append(ed)
        return distinct_typed_count(vals)

    # f.failed_25m and f.failed_logins_{20,30,45,60}m (exclusive, same customer.id, LOGIN, success == False)
    failed_windows = {
        "f.failed_25m": 25,
        "f.failed_logins_20m": 20,
        "f.failed_logins_30m": 30,
        "f.failed_logins_45m": 45,
        "f.failed_logins_60m": 60,
    }
    if fact_name in failed_windows:
        if not ok_cust:
            return None
        win = failed_windows[fact_name]
        cnt = 0
        for e in history:
            if e.get("type") == "LOGIN":
                ok_ec, ec = get_nested(e, "customer.id")
                ok_sc, sc = get_nested(e, "success")
                if ok_ec and ec == cust_id and ok_sc and sc is False and in_window(parse_ts(e["ts"]), cur_ts, win):
                    cnt += 1
        return cnt

    # f.last_memo (latest earlier TRANSFER of same account_id -> event.memo)
    if fact_name == "f.last_memo":
        if not ok_acc:
            return None
        latest_ev = None
        for e in history:
            if e.get("type") == "TRANSFER":
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id:
                    latest_ev = e
        if latest_ev is None:
            return None
        ok_m, m = get_nested(latest_ev, "memo")
        return m if ok_m else None

    # f.last_out_memo (latest earlier TRANSFER or MFS_CASHOUT of same account_id -> event.memo)
    if fact_name == "f.last_out_memo":
        if not ok_acc:
            return None
        latest_ev = None
        for e in history:
            if e.get("type") in {"TRANSFER", "MFS_CASHOUT"}:
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id:
                    latest_ev = e
        if latest_ev is None:
            return None
        ok_m, m = get_nested(latest_ev, "memo")
        return m if ok_m else None

    # f.last_reset_method (latest earlier PASSWORD_RESET of same customer.id -> event.method)
    if fact_name == "f.last_reset_method":
        if not ok_cust:
            return None
        latest_ev = None
        for e in history:
            if e.get("type") == "PASSWORD_RESET":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id:
                    latest_ev = e
        if latest_ev is None:
            return None
        ok_m, m = get_nested(latest_ev, "method")
        return m if ok_m else None

    # f.mins_since_device_change
    if fact_name == "f.mins_since_device_change":
        if not ok_cust:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") == "DEVICE_CHANGE":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.mins_since_fail
    if fact_name == "f.mins_since_fail":
        if not ok_cust:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") == "LOGIN":
                ok_ec, ec = get_nested(e, "customer.id")
                ok_sc, sc = get_nested(e, "success")
                if ok_ec and ec == cust_id and ok_sc and sc is False:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.mins_since_login (success == True)
    if fact_name == "f.mins_since_login":
        if not ok_cust:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") == "LOGIN":
                ok_ec, ec = get_nested(e, "customer.id")
                ok_sc, sc = get_nested(e, "success")
                if ok_ec and ec == cust_id and ok_sc and sc is True:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.mins_since_out (same account_id, OUTGOING_TYPES)
    if fact_name == "f.mins_since_out":
        if not ok_acc:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") in OUTGOING_TYPES:
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.mins_since_reset
    if fact_name == "f.mins_since_reset":
        if not ok_cust:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") == "PASSWORD_RESET":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.mins_since_sim_swap
    if fact_name == "f.mins_since_sim_swap":
        if not ok_cust:
            return None
        latest_ts = None
        for e in history:
            if e.get("type") == "SIM_SWAP":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id:
                    latest_ts = parse_ts(e["ts"])
        return whole_mins_between(latest_ts, cur_ts) if latest_ts is not None else None

    # f.new_device (latest earlier DEVICE_CHANGE of same customer.id -> event.new_device_id)
    if fact_name == "f.new_device":
        if not ok_cust:
            return None
        latest_ev = None
        for e in history:
            if e.get("type") == "DEVICE_CHANGE":
                ok_ec, ec = get_nested(e, "customer.id")
                if ok_ec and ec == cust_id:
                    latest_ev = e
        if latest_ev is None:
            return None
        ok_nd, nd = get_nested(latest_ev, "new_device_id")
        return nd if ok_nd else None

    # f.out_cnt_60m and f.out_count_{10,15,20,25,30}m (exclusive, same account_id, OUTGOING_TYPES)
    out_cnt_windows = {
        "f.out_cnt_60m": 60,
        "f.out_count_10m": 10,
        "f.out_count_15m": 15,
        "f.out_count_20m": 20,
        "f.out_count_25m": 25,
        "f.out_count_30m": 30,
    }
    if fact_name in out_cnt_windows:
        if not ok_acc:
            return None
        win = out_cnt_windows[fact_name]
        cnt = 0
        for e in history:
            if e.get("type") in OUTGOING_TYPES:
                ok_ea, ea = get_nested(e, "account_id")
                if ok_ea and ea == acc_id and in_window(parse_ts(e["ts"]), cur_ts, win):
                    cnt += 1
        return cnt

    # f.out_new_sum_90m (exclusive, same account_id, TRANSFER where counterparty.first_seen is missing or null)
    if fact_name == "f.out_new_sum_90m":
        if not ok_acc:
            return None
        total = 0
        for e in history:
            if e.get("type") == "TRANSFER":
                ok_ea, ea = get_nested(e, "account_id")
                ok_fs, _ = get_nested(e, "counterparty.first_seen")
                ok_am, am = get_nested(e, "amount")
                if ok_ea and ea == acc_id and not ok_fs and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 90):
                    total += am
        return total

    # f.out_sum_30m_inc (inclusive, same account_id, OUTGOING_TYPES)
    if fact_name == "f.out_sum_30m_inc":
        if not ok_acc:
            return None
        total = 0
        for e in history:
            if e.get("type") in OUTGOING_TYPES:
                ok_ea, ea = get_nested(e, "account_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ea and ea == acc_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 30):
                    total += am
        if etype in OUTGOING_TYPES:
            ok_am, am = get_nested(event, "amount")
            if ok_am and isinstance(am, int) and not isinstance(am, bool):
                total += am
        return total

    # f.out_sum_{15,30,60,90}m (exclusive, same account_id, OUTGOING_TYPES)
    out_sum_windows = {
        "f.out_sum_15m": 15,
        "f.out_sum_30m": 30,
        "f.out_sum_60m": 60,
        "f.out_sum_90m": 90,
    }
    if fact_name in out_sum_windows:
        if not ok_acc:
            return None
        win = out_sum_windows[fact_name]
        total = 0
        for e in history:
            if e.get("type") in OUTGOING_TYPES:
                ok_ea, ea = get_nested(e, "account_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ea and ea == acc_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, win):
                    total += am
        return total

    # f.small_card_10m (exclusive, same card_id, CARD_TXN, amount <= 100)
    if fact_name == "f.small_card_10m":
        if not ok_card:
            return None
        cnt = 0
        for e in history:
            if e.get("type") == "CARD_TXN":
                ok_ec, ec = get_nested(e, "card_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ec and ec == card_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and am <= 100 and in_window(parse_ts(e["ts"]), cur_ts, 10):
                    cnt += 1
        return cnt

    # f.tr_max_60m (exclusive, same account_id, TRANSFER, missing if none)
    if fact_name == "f.tr_max_60m":
        if not ok_acc:
            return None
        amts = []
        for e in history:
            if e.get("type") == "TRANSFER":
                ok_ea, ea = get_nested(e, "account_id")
                ok_am, am = get_nested(e, "amount")
                if ok_ea and ea == acc_id and ok_am and isinstance(am, int) and not isinstance(am, bool) and in_window(parse_ts(e["ts"]), cur_ts, 60):
                    amts.append(am)
        return max(amts) if amts else None

    # Anything not in the keyword table is missing
    return None