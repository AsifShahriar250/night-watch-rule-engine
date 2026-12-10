import re
import unicodedata
from typing import Any, Dict, List, Set, Tuple

REASON_MAP = {
    "account takeover": "ACCOUNT_TAKEOVER",
    "mule activity": "MULE_ACTIVITY",
    "social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "card testing": "CARD_TESTING",
    "dormant reactivation": "DORMANT_REACTIVATION",
    "no fraud reason": "NONE",
}

SEGMENT_MAP = {
    "student": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "elderly": "ELDERLY",
    "expat family": "EXPAT_FAMILY",
    "general": "GENERAL",
}

AGE_BAND_MAP = {
    "18-25": "18-25",
    "26-35": "26-35",
    "36-45": "36-45",
    "46-59": "46-59",
    "60+": "60+",
    "60 or more": "60+",
}

RAIL_SET = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
ENTRY_MODE_SET = {"ONLINE", "POS"}
VERDICT_SET = {"FRAUD", "LEGIT"}

KNOWN_FACTS: Set[str] = {
    "event.type",
    "event.amount",
    "event.account_id",
    "event.customer.id",
    "event.customer.segment",
    "event.customer.age_band",
    "event.customer.account_age_days",
    "event.customer.last_active_days",
    "event.customer.avg_monthly_out",
    "event.customer.home_geo",
    "event.geo",
    "event.device_id",
    "event.rail",
    "event.memo",
    "event.counterparty.account_id",
    "event.counterparty.bank",
    "event.counterparty.name",
    "event.counterparty.first_seen",
    "event.agent_id",
    "event.card_id",
    "event.merchant.id",
    "event.merchant.category",
    "event.merchant.country",
    "event.entry_mode",
    "event.biller_category",
    "event.source",
    "event.source_country",
    "event.success",
    "event.old_device_id",
    "event.new_device_id",
    "event.method",
    "event.beneficiary.account_id",
    "event.beneficiary.bank",
    "event.beneficiary.name",
    "event.ref_seq",
    "event.verdict",
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
    "f.agents_90m",
    "f.bills_20m",
    "f.card_30m",
    "f.card_cnt_5m",
    "f.card_count_10m",
    "f.card_max_120m",
    "f.card_max_30m",
    "f.card_txn_15m",
    "f.cash_count_60m",
    "f.cash_max_45m",
    "f.cashouts_10m",
    "f.cp_senders_30m",
    "f.cust_amt_60m",
    "f.dev_big_60m",
    "f.dev_fail_30m",
    "f.dev_people_60m",
    "f.devices_60m",
    "f.failed_25m",
    "f.failed_logins_20m",
    "f.failed_logins_30m",
    "f.failed_logins_45m",
    "f.failed_logins_60m",
    "f.last_memo",
    "f.last_out_memo",
    "f.last_reset_method",
    "f.mins_since_device_change",
    "f.mins_since_fail",
    "f.mins_since_login",
    "f.mins_since_out",
    "f.mins_since_reset",
    "f.mins_since_sim_swap",
    "f.new_device",
    "f.out_cnt_60m",
    "f.out_count_10m",
    "f.out_count_15m",
    "f.out_count_20m",
    "f.out_count_25m",
    "f.out_count_30m",
    "f.out_new_sum_90m",
    "f.out_sum_30m_inc",
    "f.out_sum_15m",
    "f.out_sum_30m",
    "f.out_sum_60m",
    "f.out_sum_90m",
    "f.payers_60m",
    "f.senders_15m",
    "f.senders_to_cp_60m",
    "f.small_card_10m",
    "f.tr_max_60m",
}


def nfc_lower(s: str) -> str:
    return unicodedata.normalize("NFC", s).lower()


def extract_facts_from_condition(cond: Dict[str, Any], out: Set[str]) -> None:
    if "all" in cond:
        for c in cond["all"]:
            extract_facts_from_condition(c, out)
    elif "any" in cond:
        for c in cond["any"]:
            extract_facts_from_condition(c, out)
    elif "not" in cond:
        extract_facts_from_condition(cond["not"], out)
    elif "fact" in cond:
        f = cond["fact"]
        if f in KNOWN_FACTS and not f.startswith("event."):
            out.add(f)


def parse_typed_literal(raw: str) -> Any:
    s = raw.strip().rstrip(".")
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return s[1:-1]
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    if s.lower() == "null":
        return None
    m_num = re.match(r"^(?:the number\s+)?(-?\d+)(?:\s+(?:taka|minutes?|days?|percent|%))?$", s, flags=re.I)
    if m_num:
        return int(m_num.group(1))
    m_str = re.match(r'^the string\s+"(.*)"$', s, flags=re.I)
    if m_str:
        return m_str.group(1)
    sl = s.lower()
    if sl in SEGMENT_MAP:
        return SEGMENT_MAP[sl]
    if sl in AGE_BAND_MAP:
        return AGE_BAND_MAP[sl]
    if s.upper() in RAIL_SET:
        return s.upper()
    if s.upper() in ENTRY_MODE_SET:
        return s.upper()
    if s.upper() in VERDICT_SET:
        return s.upper()
    return s


def parse_quoted_list(raw: str) -> List[Any]:
    if '"' in raw:
        return [m.group(1) for m in re.finditer(r'"([^"]*)"', raw)]
    parts = [x.strip() for x in re.split(r",|\band\b|\bor\b", raw) if x.strip()]
    return [parse_typed_literal(p) for p in parts]


def resolve_fact_name(subject: str) -> str:
    sl = subject.strip().lower()
    if "minutes since" in sl or "ago" in sl or "passed" in sl:
        if "beneficiary" in sl:
            return "counterparty.mins_since_beneficiary_add"
        if "sim swap" in sl:
            return "f.mins_since_sim_swap"
        if "device change" in sl:
            return "f.mins_since_device_change"
        if "password reset" in sl or "reset" in sl:
            return "f.mins_since_reset"
        if "failed login" in sl or "failed to log in" in sl:
            return "f.mins_since_fail"
        if "login" in sl:
            return "f.mins_since_login"
        if "outgoing payment" in sl:
            return "f.mins_since_out"

    m_win = re.search(r"in the (\d+) minutes? before", sl)
    win = int(m_win.group(1)) if m_win else None
    if win is not None:
        if "different" in sl and "agent" in sl and win == 90:
            return "f.agents_90m"
        if "bill payment" in sl and win == 20:
            return "f.bills_20m"
        if "card payment" in sl:
            if ("100" in sl or "at most 100" in sl) and win == 10:
                return "f.small_card_10m"
            if "largest" in sl or "maximum" in sl:
                if win == 120:
                    return "f.card_max_120m"
                if win == 30:
                    return "f.card_max_30m"
            if win == 5:
                return "f.card_cnt_5m"
            if win == 10:
                return "f.card_count_10m"
            if win == 15:
                return "f.card_txn_15m"
            if win == 30:
                return "f.card_30m"
        if "mfs cash-out" in sl and "transfer" not in sl:
            if ("largest" in sl or "maximum" in sl) and win == 45:
                return "f.cash_max_45m"
            if "same customer" in sl and win == 60:
                return "f.cash_count_60m"
            if "same account" in sl and win == 10:
                return "f.cashouts_10m"
        if "different" in sl and ("sender" in sl or "account" in sl or "payer" in sl) and "payee" in sl:
            if win == 15:
                return "f.senders_15m"
            if win == 30:
                return "f.cp_senders_30m"
            if win == 60:
                if "does not count" in sl or "payers" in sl:
                    return "f.payers_60m"
                return "f.senders_to_cp_60m"
        if "sum" in sl and ("transfers or logins" in sl or "logins or transfers" in sl) and win == 60:
            return "f.cust_amt_60m"
        if "same device" in sl:
            if "10000" in sl and win == 60:
                return "f.dev_big_60m"
            if "failed" in sl and win == 30:
                return "f.dev_fail_30m"
            if "different" in sl and "customer" in sl and win == 60:
                return "f.dev_people_60m"
        if "different" in sl and "device" in sl and "same customer" in sl and win == 60:
            return "f.devices_60m"
        if "failed" in sl and "login" in sl and "same customer" in sl:
            if win == 25:
                return "f.failed_25m"
            if win in {20, 30, 45, 60}:
                return f"f.failed_logins_{win}m"
        if "outgoing payment" in sl:
            if "sum" in sl:
                if ("also counts" in sl or "including" in sl) and win == 30:
                    return "f.out_sum_30m_inc"
                if win in {15, 30, 60, 90}:
                    return f"f.out_sum_{win}m"
            else:
                if win == 60:
                    return "f.out_cnt_60m"
                if win in {10, 15, 20, 25, 30}:
                    return f"f.out_count_{win}m"
        if "never paid before" in sl and "sum" in sl and win == 90:
            return "f.out_new_sum_90m"
        if ("largest" in sl or "maximum" in sl) and "transfer" in sl and win == 60:
            return "f.tr_max_60m"

    if "latest" in sl:
        if "memo" in sl:
            return "f.last_out_memo" if "mfs cash-out" in sl else "f.last_memo"
        if "reset" in sl and "method" in sl:
            return "f.last_reset_method"
        if "new device" in sl:
            return "f.new_device"

    if "available balance" in sl or "account's balance" in sl or "could still spend" in sl or "balance" in sl:
        return "account.balance"
    if "hour" in sl and "dhaka" in sl:
        return "txn.hour"
    if "usual city" in sl or "home" in sl:
        return "txn.geo_is_home"
    if "percentage of" in sl and "monthly" in sl:
        return "txn.amount_pct_of_monthly_avg"
    if "whether the payee is new" in sl or "never paid before" in sl or "new payee" in sl:
        return "counterparty.is_new"
    if "days ago" in sl and "first paid" in sl:
        return "counterparty.first_seen_days"
    if "confirmed" in sl and "fraudster" in sl:
        return "counterparty.confirmed_fraud"

    if "event type" in sl or "type of event" in sl:
        return "event.type"
    if "amount" in sl:
        return "event.amount"
    if "segment" in sl:
        return "event.customer.segment"
    if "age band" in sl or "customer's age" in sl:
        return "event.customer.age_band"
    if "account age" in sl or "account was opened" in sl:
        return "event.customer.account_age_days"
    if "last active" in sl:
        return "event.customer.last_active_days"
    if "average monthly outgoing" in sl:
        return "event.customer.avg_monthly_out"
    if "home city" in sl or "home district" in sl or "usual city" in sl:
        return "event.customer.home_geo"
    if "payee's bank" in sl:
        return "event.counterparty.bank"
    if "payee's name" in sl:
        return "event.counterparty.name"
    if "payee's account" in sl:
        return "event.counterparty.account_id"
    if "merchant's category" in sl or "merchant category" in sl:
        return "event.merchant.category"
    if "merchant's country" in sl or "merchant country" in sl:
        return "event.merchant.country"
    if "merchant" in sl:
        return "event.merchant.id"
    if "entry mode" in sl or "how the card was used" in sl:
        return "event.entry_mode"
    if "biller category" in sl or "kind of bill" in sl:
        return "event.biller_category"
    if "source country" in sl or "remittance came from" in sl:
        return "event.source_country"
    if "salary" in sl and "source" in sl:
        return "event.source"
    if "reset method" in sl or "password was reset" in sl:
        return "event.method"
    if "rail" in sl:
        return "event.rail"
    if "memo" in sl:
        return "event.memo"
    if "device" in sl:
        return "event.device_id"
    if "city" in sl or "district" in sl or "where this event" in sl:
        return "event.geo"
    if "agent" in sl:
        return "event.agent_id"
    if "card" in sl:
        return "event.card_id"
    return "unknown.fact"


def parse_leaf(phrase: str) -> Dict[str, Any]:
    p = phrase.strip().rstrip(".")
    pl = p.lower()

    if "one of an empty list of values, which is never true" in pl:
        return {"fact": "event.type", "op": "in", "value": []}
    if "all of an empty list of conditions are met, which is always true" in pl:
        return {"all": []}

    if pl.startswith("it is not the case that "):
        inner = p[len("it is not the case that "):].strip()
        return {"not": parse_condition_expr(inner)}

    event_type_phrases = {
        "transfer": "TRANSFER",
        "mfs cash-out": "MFS_CASHOUT",
        "card payment": "CARD_TXN",
        "bill payment": "BILL_PAY",
        "login": "LOGIN",
        "device change": "DEVICE_CHANGE",
        "sim swap": "SIM_SWAP",
        "password reset": "PASSWORD_RESET",
        "beneficiary add": "BENEFICIARY_ADD",
        "salary credit": "SALARY_CREDIT",
        "incoming remittance": "REMITTANCE_IN",
        "analyst verdict": "ANALYST_VERDICT",
    }
    for ep_words, ep_code in event_type_phrases.items():
        if re.match(rf"^(?:it(?:'s| is)\s+(?:a|an)\s+{re.escape(ep_words)})$", pl):
            return {"fact": "event.type", "op": "eq", "value": ep_code}

    if "transfer to a payee" in pl and "never paid before" in pl:
        return {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "TRANSFER"},
                {"fact": "counterparty.is_new", "op": "eq", "value": True},
            ]
        }

    m_sim = re.search(r"(?:sim\s+swap|sim\s+(?:was\s+)?swapped).*?(-?\d+)\s+minutes?\s+ago\s+or\s+less", pl)
    if m_sim:
        return {"fact": "f.mins_since_sim_swap", "op": "lte", "value": int(m_sim.group(1))}

    m_sim_gt = re.search(r"(?:sim\s+swap|sim\s+(?:was\s+)?swapped).*?more\s+than\s+(-?\d+)\s+minutes?\s+ago", pl)
    if m_sim_gt:
        return {"fact": "f.mins_since_sim_swap", "op": "gt", "value": int(m_sim_gt.group(1))}

    m_amt_gte = re.search(r"(?:amount\s+is\s+(-?\d+)\s+taka\s+or\s+more|amount\s+is\s+at\s+least\s+(-?\d+)\s+taka)", pl)
    if m_amt_gte:
        val = int(m_amt_gte.group(1) or m_amt_gte.group(2))
        return {"fact": "event.amount", "op": "gte", "value": val}

    m_out = re.search(
        r"(?:(\d+)\s+or\s+more|at\s+least\s+(\d+))\s+outgoing\s+payments?.*?\bin\s+the\s+(\d+)\s+minutes?\s+before",
        pl,
    )
    if m_out:
        cnt = int(m_out.group(1) or m_out.group(2))
        win = int(m_out.group(3))
        fact_k = "f.out_cnt_60m" if win == 60 else f"f.out_count_{win}m"
        return {"fact": fact_k, "op": "gte", "value": cnt}

    m_fl = re.search(r"failed to log in\s+(\d+)\s+or\s+more\s+times\s+in\s+the\s+(\d+)\s+minutes?\s+before", pl)
    if m_fl:
        cnt, win = int(m_fl.group(1)), int(m_fl.group(2))
        fact_k = "f.failed_25m" if win == 25 else f"f.failed_logins_{win}m"
        return {"fact": fact_k, "op": "gte", "value": cnt}

    if "payee" in pl and "confirmed" in pl and "fraudster" in pl:
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}

    if "outside" in pl and ("usual city" in pl or "home" in pl):
        return {"fact": "txn.geo_is_home", "op": "eq", "value": False}
    if ("in" in pl or "from" in pl) and ("usual city" in pl or "home" in pl):
        return {"fact": "txn.geo_is_home", "op": "eq", "value": True}

    m = re.match(r"^(.*?)\s+is\s+missing\s+or\s+null$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "is_missing", "value": None}

    m = re.match(r"^(.*?)\s+contains\s+any\s+of\s+these(?:,\s*ignoring\s+case)?:\s*(.*)$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "contains_any", "value": parse_quoted_list(m.group(2))}

    m = re.match(r"^(.*?)\s+is\s+one\s+of(?:\s+these)?:\s*(.*)$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "in", "value": parse_quoted_list(m.group(2))}

    m = re.match(r"^(.*?)\s+is\s+none\s+of(?:\s+these)?:\s*(.*)$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "not_in", "value": parse_quoted_list(m.group(2))}

    m = re.match(r"^(.*?)\s+(?:is\s+)?(?:at\s+least\s+(-?\d+)|(-?\d+)\s+or\s+more)(?:\s+(?:taka|minutes?|days?|percent|%))?$", p, flags=re.I)
    if m:
        val = int(m.group(2) or m.group(3))
        return {"fact": resolve_fact_name(m.group(1)), "op": "gte", "value": val}

    m = re.match(r"^(.*?)\s+(?:is\s+)?(?:no\s+more\s+than\s+(-?\d+)|(-?\d+)\s+or\s+less)(?:\s+(?:taka|minutes?|days?|percent|%))?$", p, flags=re.I)
    if m:
        val = int(m.group(2) or m.group(3))
        return {"fact": resolve_fact_name(m.group(1)), "op": "lte", "value": val}

    m = re.match(r"^(.*?)\s+(?:is\s+)?(?:more\s+than|greater\s+than|over)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|percent|%))?$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "gt", "value": int(m.group(2))}

    m = re.match(r"^(.*?)\s+(?:is\s+)?(?:less\s+than|under)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|percent|%))?$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "lt", "value": int(m.group(2))}

    m = re.match(r"^(.*?)\s+(?:is\s+not\s+equal\s+to|is\s+not|does\s+not\s+equal|something\s+other\s+than)\s+(.*)$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "neq", "value": parse_typed_literal(m.group(2))}

    m = re.match(r"^(.*?)\s+(?:is\s+equal\s+to|equals|is)\s+(.*)$", p, flags=re.I)
    if m:
        return {"fact": resolve_fact_name(m.group(1)), "op": "eq", "value": parse_typed_literal(m.group(2))}

    raise ValueError(f"Unrecognized condition leaf: {phrase}")


def parse_condition_expr(expr: str) -> Dict[str, Any]:
    s = expr.strip().rstrip(".")

    m_list_all = re.match(
        r"^(?:all of these|three things(?: come together)?|two things(?: come together)?|four things(?: come together)?):\s*(.*)$",
        s,
        flags=re.I,
    )
    if m_list_all:
        s = m_list_all.group(1).strip()

    m_list_any = re.match(r"^any one of these:\s*(.*)$", s, flags=re.I)
    if m_list_any:
        items = [x.strip() for x in re.split(r",\s*(?:or\s+)?|\s+or\s+", m_list_any.group(1)) if x.strip()]
        return {"any": [parse_condition_expr(x) for x in items]}

    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and s[i:].lower().startswith(", and "):
            parts.append("".join(buf).strip())
            buf = []
            i += 6
            continue
        buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())

    if len(parts) > 1:
        children = []
        for part in parts:
            part_clean = re.sub(r"^on top of both of those\s+", "", part, flags=re.I).strip()
            children.append(parse_condition_expr(part_clean))
        return {"all": children}

    # Match top-level "either <X> or <Y>" without splitting inside "<num> ... or more/less" or parentheses
    m_either_start = re.match(r"^either\s+(.*)$", s, flags=re.I)
    if m_either_start:
        rest = m_either_start.group(1)
        depth = 0
        split_idx = None
        for idx in range(len(rest)):
            ch = rest[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and rest[idx:].lower().startswith(" or "):
                after = rest[idx + 4 :].lstrip().lower()
                if after.startswith(("more", "less")):
                    continue
                split_idx = idx
                break
        if split_idx is not None:
            left_raw = rest[:split_idx].strip()
            right_raw = rest[split_idx + 4 :].strip()
            m_win_tail = re.search(r"(\bin the \d+ minutes? before this one)$", right_raw, flags=re.I)
            if m_win_tail and "in the " not in left_raw.lower() and "outgoing payments" in left_raw.lower():
                left_raw = f"{left_raw} {m_win_tail.group(1)}"
            return {"any": [parse_condition_expr(left_raw), parse_condition_expr(right_raw)]}

    m_both = re.match(r"^both\s+(.*?)\s+and\s+(.*)$", s, flags=re.I)
    if m_both:
        return {"all": [parse_condition_expr(m_both.group(1)), parse_condition_expr(m_both.group(2))]}

    return parse_leaf(s)


def parse_outcome_and_stop(text: str) -> Tuple[Dict[str, Any], bool]:
    low = text.lower()
    if "decline it" in low:
        decision = "DECLINE"
    elif "hold it" in low:
        decision = "HOLD"
    elif "approve it" in low:
        decision = "APPROVE"
    else:
        raise ValueError(f"Missing decision in rule: {text}")

    reason = "NONE"
    for phrase, code in REASON_MAP.items():
        if phrase in low:
            reason = code
            break

    freeze = ("freeze the account" in low) if decision == "DECLINE" else False

    if "don't check any further rules" in low or "do not check any further rules" in low or "stop checking" in low:
        stop = True
    elif "keep checking the rest" in low or "continue checking" in low:
        stop = False
    else:
        raise ValueError(f"Missing stop flag in rule: {text}")

    return {"decision": decision, "reason": reason, "freeze": freeze}, stop


def compile_ruleset(ruleset_obj: Dict[str, Any]) -> Dict[str, Any]:
    compiled_rules: List[Dict[str, Any]] = []
    raw_rules = ruleset_obj.get("rules", [])
    sorted_rules = sorted(raw_rules, key=lambda r: (r["priority"], r["id"]))

    for r in sorted_rules:
        if not r.get("enabled", True):
            continue
        text = r["text"].strip()
        then_obj, stop = parse_outcome_and_stop(text)

        m_if = re.match(r"^If\s+(.*?),\s*(?:then\s+)?(?:approve|hold|decline)\s+it.*$", text, flags=re.I)
        m_when = re.match(r"^(?:Approve|Hold|Decline)\s+it.*?\s+when\s+(.*?)\.\s*(?:Once that matches|Then|And).*$", text, flags=re.I)
        if m_if:
            cond_str = m_if.group(1)
        elif m_when:
            cond_str = m_when.group(1)
        else:
            cond_str = re.split(r",\s*(?:then\s+)?(?:approve|hold|decline)\s+it", text, maxsplit=1, flags=re.I)[0]
            cond_str = re.sub(r"^If\s+", "", cond_str, flags=re.I)

        when_cond = parse_condition_expr(cond_str)
        needed_facts: Set[str] = set()
        extract_facts_from_condition(when_cond, needed_facts)

        compiled_rules.append({
            "id": r["id"],
            "priority": r["priority"],
            "when": when_cond,
            "then": then_obj,
            "stop": stop,
            "needed_facts": needed_facts,
        })

    return {
        "version": ruleset_obj.get("version", ""),
        "default": ruleset_obj.get("default", {"decision": "APPROVE", "reason": "NONE"}),
        "rules": compiled_rules,
    }


def eval_op(fact_val: Any, op: str, target_val: Any) -> bool:
    if op == "is_missing":
        return fact_val is None
    if fact_val is None:
        return False

    if op == "eq":
        return type(fact_val) is type(target_val) and fact_val == target_val
    if op == "neq":
        return type(fact_val) is type(target_val) and fact_val != target_val

    if op in {"gt", "gte", "lt", "lte"}:
        if isinstance(fact_val, bool) or not isinstance(fact_val, int):
            return False
        if isinstance(target_val, bool) or not isinstance(target_val, int):
            return False
        if op == "gt":
            return fact_val > target_val
        if op == "gte":
            return fact_val >= target_val
        if op == "lt":
            return fact_val < target_val
        if op == "lte":
            return fact_val <= target_val

    if op in {"in", "not_in"}:
        if not isinstance(target_val, list):
            return False
        matched = any(type(fact_val) is type(x) and fact_val == x for x in target_val)
        return matched if op == "in" else not matched

    if op == "contains_any":
        if not isinstance(fact_val, str) or not isinstance(target_val, list):
            return False
        fn = nfc_lower(fact_val)
        for item in target_val:
            if isinstance(item, str) and nfc_lower(item) in fn:
                return True
        return False

    return False


def eval_condition(cond: Dict[str, Any], facts: Dict[str, Any]) -> bool:
    if "all" in cond:
        return all(eval_condition(c, facts) for c in cond["all"])
    if "any" in cond:
        return any(eval_condition(c, facts) for c in cond["any"])
    if "not" in cond:
        return not eval_condition(cond["not"], facts)
    return eval_op(facts.get(cond["fact"]), cond["op"], cond.get("value"))
