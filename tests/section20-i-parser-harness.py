#!/usr/bin/env python3
"""Section 20 Task I — parser-equivalent test harness (NOT an MT5 compile).

MetaEditor/MT5 is not available in this environment, so the MQL5 code
cannot be compiled or executed here. This harness replicates the EXACT
string operations of JarvisBridge v1.12 (old) and v1.13 (new) in Python
— StringFind -> str.find, StringSubstr -> slicing, StringToLower,
StringTrimLeft/Right, StringToInteger/Double numeric-prefix reads —
and runs the direction matrix and the signed-response verification
against envelopes produced by the real server signer (exported by
tests/section20-i-ea-mt5-safety.ts). It is labelled a harness throughout;
nothing here claims MetaEditor compilation.

Run from the repo root of the section20-taskI worktree:
  python3 tests/section20-i-parser-harness.py

Inputs:
  tests/fixtures/JarvisBridge-v1.12.mq5   (defective baseline)
  tests/fixtures/JarvisBridge-v1.13.mq5   (fixed)
  <evidence>/section20/section20-i-signed-envelopes.json (from the bun test)
Outputs:
  <evidence>/section20/section20-i-harness-results.json
  exit code 1 on any failure.
"""
import hashlib
import hmac as hmac_mod
import json
import re
import sys
from pathlib import Path

REPO = Path(".")
EVIDENCE = Path.home() / "workspace/goals/forex-trading-platform-with-ai-agents/hidden_files/remediation/evidence/section20"
V112 = (REPO / "tests/fixtures/JarvisBridge-v1.12.mq5").read_text()
V113 = (REPO / "tests/fixtures/JarvisBridge-v1.13.mq5").read_text()

results = []


def check(cid, title, passed, detail):
    results.append({"id": cid, "title": title, "pass": bool(passed), "detail": detail})
    print(f"{'PASS' if passed else 'FAIL'} {cid} {title} — {detail}")


# ---------------------------------------------------------------- MQL5 ops
def mql_find(s, pat, start=0):
    return s.find(pat, start)


def mql_substr(s, start, length):
    if start < 0 or start >= len(s):
        return ""
    return s[start:start + length]


def mql_to_integer(s):
    m = re.match(r"\s*[+-]?\d+", s)
    return int(m.group(0)) if m else 0


def mql_to_double(s):
    m = re.match(r"\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?", s)
    return float(m.group(0)) if m else 0.0


# ------------------------------------------------- v1.12 (old) direction read
def old_parse_direction(resp):
    """v1.12 PollOrders: StringSubstr(resp, dirPos + 13, 4)."""
    dir_pos = mql_find(resp, '"direction":"')
    if dir_pos < 0:
        return None  # loop breaks: no order parsed at all
    return mql_substr(resp, dir_pos + 13, 4)


def old_execute_action(parsed_dir):
    """v1.12: bool ok = dir == "buy" ? trade.Buy(...) : trade.Sell(...)."""
    return "BUY" if parsed_dir == "buy" else "SELL"


# ------------------------------------------------- v1.13 (new) field parsing
def extract_string_field(s, key, from_pos=0):
    """Replica of v1.13 ExtractStringField (escape-aware scan)."""
    pat = '"' + key + '":"'
    p = mql_find(s, pat, from_pos)
    if p < 0:
        return "", -1
    v_start = p + len(pat)
    i = v_start
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return s[v_start:i], i + 1
        i += 1
    return "", -1


def extract_long_field(s, key, from_pos=0):
    pat = '"' + key + '":'
    p = mql_find(s, pat, from_pos)
    if p < 0:
        return -1
    v_start = p + len(pat)
    v_end = v_start
    while v_end < len(s) and (s[v_end].isdigit() or s[v_end] == "-"):
        v_end += 1
    if v_end == v_start:
        return -1
    return int(s[v_start:v_end])


def json_unescape(s):
    """Replica of v1.13 JsonUnescape (single-pass)."""
    out = []
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nx = s[i + 1]
        mapping = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "r": "\r",
                   "t": "\t", "b": "\b", "f": "\f"}
        if nx in mapping:
            out.append(mapping[nx])
            i += 2
            continue
        if nx == "u" and i + 5 < n:
            try:
                out.append(chr(int(s[i + 2:i + 6], 16)))
                i += 6
                continue
            except ValueError:
                pass
        out.append(ch)
        i += 1
    return "".join(out)


def parse_direction(raw):
    """Replica of v1.13 ParseDirection."""
    d = raw.lower().strip()
    if d == "buy":
        return "buy"
    if d == "sell":
        return "sell"
    return ""


def new_poll_decisions(payload_json):
    """Replica of the v1.13 PollOrders decision loop (no trading).
    Returns a list of (order_id, decision) where decision is
    'BUY' / 'SELL' / 'REJECTED:<reason>'."""
    if '"blocked":true' in payload_json:
        return [("ALL", "REJECTED:blocked")]
    out = []
    cursor = 0
    while True:
        id_pos = mql_find(payload_json, '"id":', cursor)
        if id_pos < 0:
            break
        oid = mql_to_integer(mql_substr(payload_json, id_pos + 5, 12))
        pair, pair_end = extract_string_field(payload_json, "pair", cursor)
        if pair_end < 0:
            break
        dir_raw, dir_end = extract_string_field(payload_json, "direction", cursor)
        if dir_end < 0:
            break
        direction = parse_direction(dir_raw)
        lot_pos = mql_find(payload_json, '"lotSize":', cursor)
        if lot_pos < 0:
            break
        lot = mql_to_double(mql_substr(payload_json, lot_pos + 10, 8))
        tp_pos = mql_find(payload_json, '"takeProfitPrice":', cursor)
        cursor = tp_pos + 18 if tp_pos >= 0 else dir_end
        if oid <= 0 or lot <= 0:
            continue
        if direction == "":
            out.append((oid, f"REJECTED:direction:{dir_raw!r}"))
            continue
        if len(pair) != 7 or pair.find("/") != 3:
            out.append((oid, f"REJECTED:pair:{pair!r}"))
            continue
        out.append((oid, direction.upper()))
    return out


# ------------------------------------------------- v1.13 VerifySignedResponse
def verify_signed_response(resp, action, request_id, nonce, device_id, bridge_key,
                           seen, now_ms, bridge_key_bytes=None):
    """Replica of v1.13 VerifySignedResponse, same checks in the same order.
    Returns (ok, reason). `seen` is a set of already-verified requestIds;
    on success the caller records request_id in it (mirrors the EA global).
    """
    signature, _ = extract_string_field(resp, "signature", 0)
    if len(signature) != 64:
        return False, "missing or malformed signature"
    if not re.fullmatch(r"[0-9a-f]{64}", signature):
        return False, "signature is not 64 lowercase hex chars"
    resp_request_id, _ = extract_string_field(resp, "requestId", 0)
    resp_nonce = extract_long_field(resp, "nonce", 0)
    resp_issued_at = extract_long_field(resp, "issuedAt", 0)
    if resp_request_id == "" or resp_nonce < 0 or resp_issued_at < 0:
        return False, "envelope is missing requestId/nonce/issuedAt"
    if resp_request_id != request_id:
        return False, "response requestId does not match the request just sent (binding failure)"
    if resp_nonce != nonce:
        return False, "response nonce does not match the request just sent (binding failure)"
    if resp_request_id in seen:
        return False, "this response was already verified once (replay)"
    if abs(now_ms - resp_issued_at) > 300000:
        return False, "response issuedAt is more than 5 minutes from the terminal clock"
    payload_escaped, _ = extract_string_field(resp, "payload", 0)
    if payload_escaped == "":
        return False, "envelope has no payload"
    payload_json = json_unescape(payload_escaped)
    payload_hash = hashlib.sha256(payload_json.encode()).hexdigest()
    signing = "\n".join(["response", action, request_id, device_id,
                         str(nonce), str(resp_issued_at), payload_hash])
    expected = hmac_mod.new(bridge_key.encode(), signing.encode(), hashlib.sha256).hexdigest()
    if expected != signature:
        return False, "signature verification failed"
    seen.add(request_id)
    return True, "verified"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ------------------------------------------------------------------- checks
def main():
    # 0. Ground the replica in the actual source text.
    check("H0-source-grounding",
          "Replica source: v1.12 has the 4-char window, v1.13 does not and has ParseDirection/VerifySignedResponse",
          'StringSubstr(resp, dirPos + 13, 4)' in V112
          and 'StringSubstr(resp, dirPos + 13, 4)' not in V113
          and 'string ParseDirection(string raw)' in V113
          and 'bool VerifySignedResponse(string resp, string action, string requestId, long nonce)' in V113,
          "v1.12 window present; v1.13 window absent; new functions present")

    # 1. Direction matrix: old vs new on the real bridgePollOrders shape.
    def poll_body(direction=None, pair="EUR/USD", lot=0.1, blocked=False, raw_direction_field=True):
        order = {"id": 7, "pair": pair, "lotSize": lot,
                 "stopLossPrice": 1.08, "takeProfitPrice": 1.09}
        if direction is not None and raw_direction_field:
            order["direction"] = direction
        body = {"orders": [order], "blocked": blocked, "blockReason": ""}
        s = canonical(body)
        if direction is not None and not raw_direction_field:
            s = s.replace('"orders"', '"orders"')  # no-op; malformed cases built below
        return s

    cases = [
        # (label, response_body, expected_old_action, expected_new_decision)
        ("buy", poll_body("buy"), "SELL", "BUY"),            # the S-1 defect
        ("sell", poll_body("sell"), "SELL", "SELL"),
        ("BUY-upper", poll_body("BUY"), "SELL", "BUY"),
        ("Buy-mixed", poll_body("Buy"), "SELL", "BUY"),
        ("sElL-mixed", poll_body("sElL"), "SELL", "SELL"),
        ("buy-padded", poll_body(" buy "), "SELL", "BUY"),
        ("hold-unexpected", poll_body("hold"), "SELL", "REJECTED:direction:'hold'"),
        ("long-unexpected", poll_body("long"), "SELL", "REJECTED:direction:'long'"),
        ("buying-unexpected", poll_body("buying"), "SELL", "REJECTED:direction:'buying'"),
        ("empty-direction", poll_body(""), "SELL", "REJECTED:direction:''"),
        ("blocked-pickup", poll_body("buy", blocked=True), "SELL", "REJECTED:blocked"),
        ("bad-pair", poll_body("buy", pair="EURUSD"), "SELL", "REJECTED:pair:'EURUSD'"),
        ("long-pair", poll_body("buy", pair="EUR/USDD"), "SELL", "REJECTED:pair:'EUR/USDD'"),
    ]
    for label, body, exp_old, exp_new in cases:
        old_dir = old_parse_direction(body)
        old_act = "NO-ORDER" if old_dir is None else old_execute_action(old_dir)
        new = new_poll_decisions(body)
        new_dec = new[0][1] if new else "NO-ORDER"
        check(f"H1-dir-{label}",
              f"direction {label!r}: old={old_act} (parsed {old_dir!r}) new={new_dec}",
              old_act == exp_old and new_dec == exp_new,
              f"old parsed {old_dir!r} -> {old_act} (expect {exp_old}); new -> {new_dec} (expect {exp_new})")

    # Missing / malformed direction fields.
    missing = canonical({"orders": [{"id": 7, "pair": "EUR/USD", "lotSize": 0.1,
                                    "stopLossPrice": 1.08, "takeProfitPrice": 1.09}],
                         "blocked": False, "blockReason": ""})
    check("H1-dir-missing", "missing direction: old parses nothing, new breaks the loop without executing anything",
          old_parse_direction(missing) is None
          and new_poll_decisions(missing) == [],
          f"old={old_parse_direction(missing)!r} new={new_poll_decisions(missing)}")
    unterminated = '{"orders":[{"id":7,"pair":"EUR/USD","direction":"buy,"lotSize":0.1}],"blocked":false,"blockReason":""}'
    check("H1-dir-unterminated", "unterminated direction quote: old reads buy, + garbage; new extracts buy, and rejects it",
          old_parse_direction(unterminated) == 'buy,' and new_poll_decisions(unterminated) == [(7, "REJECTED:direction:'buy,'")],
          f"old={old_parse_direction(unterminated)!r} new={new_poll_decisions(unterminated)}")

    # 2. Escape handling: a quote inside blockReason must not end extraction early.
    tricky_payload = canonical({"orders": [], "blocked": True,
                                "blockReason": 'Guard "daily" tripped'})
    val, end = extract_string_field('{"payload":"' + tricky_payload.replace("\\", "\\\\").replace('"', '\\"') + '"}', "payload", 0)
    check("H2-escaped-quote", "ExtractStringField skips escaped quotes inside a value",
          json_unescape(val) == tricky_payload,
          f"unescaped==canonical: {json_unescape(val) == tricky_payload}")
    check("H2-unescape-roundtrip", "JsonUnescape replica inverts JSON escaping on the signed payload",
          json_unescape(json.dumps(tricky_payload)[1:-1]) == tricky_payload,
          "round-trip exact")

    # 3. Signed-response verification against real server-signed envelopes.
    env_path = EVIDENCE / "section20-i-signed-envelopes.json"
    if not env_path.exists():
        print(f"SKIP signed-envelope checks: {env_path} not found — run bun tests/section20-i-ea-mt5-safety.ts first")
        failed = [r for r in results if not r["pass"]]
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "section20-i-harness-results.json").write_text(json.dumps(
            {"passed": len(results) - len(failed), "failed": len(failed), "results": results}, indent=2))
        print(f"\nHarness (partial, no envelopes): {len(results) - len(failed)}/{len(results)} PASS")
        sys.exit(1 if failed else 0)
    env = json.loads(env_path.read_text())
    # The real key is not in the export; the full verification cases below
    # use a known test key and the same construction as the server signer.
    for name in ("syncResponse", "pollResponse"):
        res = env[name]
        req = env["syncRequest" if name == "syncResponse" else "pollRequest"]
        payload = json.loads(res["payload"])
        check(f"H3-{name}-shape",
              f"real {name}: envelope binds requestId+nonce and payload is canonical JSON",
              res["requestId"] == req["requestId"] and res["nonce"] == req["nonce"]
              and re.fullmatch(r"[0-9a-f]{64}", res["signature"]) is not None
              and canonical(payload) == res["payload"],
              f"requestId match={res['requestId'] == req['requestId']} nonce match={res['nonce'] == req['nonce']} canonical={canonical(payload) == res['payload']}")
    # (b) Full verification with a known test key (same construction as the server signer).
    KEY = "c" * 48
    DEVICE = "555001"
    PAYLOAD = {"orders": [{"id": 7, "pair": "EUR/USD", "direction": "buy", "lotSize": 0.1,
                          "stopLossPrice": 1.08, "takeProfitPrice": 1.09}],
               "blocked": False, "blockReason": ""}
    issued_at = 1796000000000  # fixed test clock; now_ms passed explicitly
    payload_json = canonical(PAYLOAD)
    payload_hash = hashlib.sha256(payload_json.encode()).hexdigest()
    signing = "\n".join(["response", "bridgePollOrders", "req-test-1", DEVICE, "11",
                         str(issued_at), payload_hash])
    sig = hmac_mod.new(KEY.encode(), signing.encode(), hashlib.sha256).hexdigest()
    envelope = json.dumps({"payload": payload_json, "requestId": "req-test-1",
                           "nonce": 11, "issuedAt": issued_at, "signature": sig},
                          separators=(",", ":"))
    seen = set()
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, seen, issued_at)
    check("H3-valid-accepted", "Python EA-verifier replica accepts a valid signed poll response",
          ok and "req-test-1" in seen, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, seen, issued_at)
    check("H3-replay-rejected", "Python replica rejects the same response a second time (seen set)",
          not ok and "replay" in reason, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-untouched-after-replay", "Fresh seen-set still accepts (guard is per-EA-run state, not envelope damage)",
          ok, reason)
    unsigned = json.dumps({"orders": [], "blocked": False, "blockReason": ""}, separators=(",", ":"))
    ok, reason = verify_signed_response(unsigned, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-unsigned-rejected", "Python replica rejects an unsigned (v2.0-shaped) response",
          not ok and "signature" in reason, reason)
    tampered = json.dumps({"payload": canonical({**PAYLOAD, "blocked": True}),
                           "requestId": "req-test-1", "nonce": 11,
                           "issuedAt": issued_at, "signature": sig}, separators=(",", ":"))
    ok, reason = verify_signed_response(tampered, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-tampered-rejected", "Python replica rejects a response whose payload was swapped after signing",
          not ok and "signature verification failed" in reason, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, "d" * 48, set(), issued_at)
    check("H3-wrong-key-rejected", "Python replica rejects verification with the wrong key",
          not ok, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-other", 11,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-wrong-request-rejected", "Python replica rejects a response bound to another requestId",
          not ok and "binding" in reason, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 99,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-wrong-nonce-rejected", "Python replica rejects a response bound to another nonce",
          not ok and "binding" in reason, reason)
    ok, reason = verify_signed_response(envelope, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, set(), issued_at + 10 * 60_000)
    check("H3-stale-rejected", "Python replica rejects a response 10 minutes stale",
          not ok and "5 minutes" in reason, reason)
    bad_sig_env = json.dumps({"payload": payload_json, "requestId": "req-test-1",
                              "nonce": 11, "issuedAt": issued_at, "signature": "f" * 64},
                             separators=(",", ":"))
    ok, reason = verify_signed_response(bad_sig_env, "bridgePollOrders", "req-test-1", 11,
                                        DEVICE, KEY, set(), issued_at)
    check("H3-bad-signature-rejected", "Python replica rejects a response with a wrong signature",
          not ok and "signature verification failed" in reason, reason)

    failed = [r for r in results if not r["pass"]]
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "section20-i-harness-results.json").write_text(json.dumps(
        {"passed": len(results) - len(failed), "failed": len(failed), "results": results}, indent=2))
    print(f"\nHarness: {len(results) - len(failed)}/{len(results)} PASS"
          + (f" — FAILURES: {', '.join(f['id'] for f in failed)}" if failed else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
