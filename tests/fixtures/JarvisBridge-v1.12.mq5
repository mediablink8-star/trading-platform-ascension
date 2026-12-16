//+------------------------------------------------------------------+
//| JarvisBridge.mq5 - Jarvis Trading Platform <-> FundedNext MT5    |
//| Install: MT5 > File > Open Data Folder > MQL5/Experts, paste     |
//| this file, compile in MetaEditor (F7), attach to any chart.      |
//| MT5 > Tools > Options > Expert Advisors: tick "Allow WebRequest" |
//| and add ONLY the BASE ORIGIN of the Bridge URL to the list -     |
//| scheme + host, NO path (e.g. https://<host>.metaaivm.com,        |
//| NOT .../spaces/v2/trading-platform/actions). Adding the full     |
//| Bridge URL with its path to the allow-list often fails. The      |
//| FULL Bridge URL belongs ONLY in the EA Inputs (BridgeUrl).       |
//|                                                                  |
//| HTTP 1001 means MetaTrader could not connect / the request       |
//| timed out - it NEVER reached the platform (0 bytes back is       |
//| expected). See the 1001 hint this EA logs for the fix.           |
//|                                                                  |
//| DIAGNOSTICS (v1.12): this EA logs EVERYTHING it does to the      |
//| Experts tab with lines starting [JarvisBridge] - an init banner  |
//| (BridgeUrl / BridgeKey SET or EMPTY, AllowLiveTrading, account   |
//| login + server), one line per sync attempt with the WebRequest   |
//| result / error code, and a live status panel at the top-left of  |
//| the chart itself. If the Experts tab shows ONLY the MT5 system   |
//| line "automated trading is enabled" and no [JarvisBridge] line   |
//| at all, this EA is NOT running on that chart.                    |
//|                                                                  |
//| SECURITY (v1.12, protocol v2): every request is SIGNED. The     |
//| Bridge Key is now an HMAC-SHA256 signing key and is NEVER sent   |
//| in a request body again. Each request carries a signed envelope  |
//| (requestId, deviceId = this account login, a persistent nonce,   |
//| the nonce epoch, issuedAt, and the HMAC over the canonical       |
//| payload). The server rejects unsigned requests, replays, reused  |
//| or out-of-order nonces, and expired requests — v1.11 stops       |
//| working entirely. The nonce is kept in a terminal GlobalVariable |
//| (survives EA restarts and terminal restarts). If the key is      |
//| rotated in the Broker tab, paste the NEW key AND the new         |
//| NonceEpoch input below — the epoch bump restarts the counter.    |
//| If the EA ever loses its counter (terminal data folder wiped),   |
//| rotate the key in the Broker tab to start a fresh epoch.         |
//|                                                                  |
//| The EA reads THIS terminal's account (already logged in to your  |
//| FundedNext server) and posts balance / equity / positions to the |
//| platform every SyncSeconds. It only places orders when the       |
//| platform has live execution ON and AllowLiveTrading is true.     |
//+------------------------------------------------------------------+
#property strict
#property version   "1.12"
#property description "JarvisBridge - syncs this MT5 account to the Jarvis Trading Platform."
#property description "Logs every step to Experts as [JarvisBridge] and shows live status on the chart."
#property description "v1.12 signs every request (HMAC-SHA256 + persistent nonce). v1.11 is rejected by the server."
#include <Trade\Trade.mqh>
CTrade trade;

input string BridgeUrl        = "";     // Bridge URL - the platform actions endpoint (from the Broker tab)
input string BridgeKey        = "";     // Bridge Key - from the Broker tab (HMAC signing key; NEVER sent in a request)
input int    NonceEpoch       = 1;      // Nonce epoch - bump ONLY when the bridge key is rotated in the Broker tab
input bool   AllowLiveTrading = false;  // Keep false for the read-only test phase
input int    SyncSeconds      = 5;      // Sync interval in seconds

//--- Diagnostic state, shown on the chart panel and in the Experts log
int    g_attempts  = 0;        // sync attempts since the EA started
int    g_ok        = 0;        // syncs the platform accepted (HTTP 2xx)
int    g_failed    = 0;        // syncs that never reached / were rejected
int    g_lastHttp  = 0;        // last WebRequest HTTP status (0 = no response)
int    g_lastErr   = 0;        // last WebRequest error code (0 = none)
int    g_consecFail = 0;       // consecutive failed syncs (connect failures keep retrying)
string g_state     = "STARTING";
string g_detail    = "";
string g_lastSync  = "never";
bool   g_firstTick = false;

string Sym(string pair) { string s = pair; StringReplace(s, "/", ""); return s; }

string JsonEsc(string s) { StringReplace(s, "\\", "\\\\"); StringReplace(s, "\"", "\\\""); return s; }

string YesNo(bool b) { return b ? "YES" : "NO"; }

// BridgeKey is never printed in full - only that it is set, its length
// and a masked hint, so the Experts log can be shared safely.
string MaskKey() {
   int n = StringLen(BridgeKey);
   if(n == 0) return "EMPTY";
   if(n <= 6) return "SET (length " + IntegerToString(n) + ")";
   return "SET (" + StringSubstr(BridgeKey, 0, 3) + "..." + StringSubstr(BridgeKey, n - 2) + ", length " + IntegerToString(n) + ")";
}

string UrlState() {
   if(BridgeUrl == "") return "EMPTY  <-- NOT SET";
   return "SET (" + BridgeUrl + ")";
}

string KeyState() {
   if(BridgeKey == "") return "EMPTY  <-- NOT SET";
   return MaskKey();
}

//+------------------------------------------------------------------+
//| v1.12 SIGNED REQUESTS (protocol v2)                              |
//|                                                                  |
//| The server verifies every request. The signing string is:        |
//|   action + "\n" + requestId + "\n" + deviceId + "\n"          |
//|   + nonce + "\n" + epoch + "\n" + issuedAt + "\n"             |
//|   + SHA256(canonical payload)                                    |
//| and the signature is HMAC-SHA256(BridgeKey, signing string).     |
//| Canonical payload = object keys sorted, numbers via CanonNum,    |
//| no spaces, null for missing SL/TP. ANY deviation (unsorted keys, |
//| %.2f floats, a bare-number login) fails the signature — the      |
//| server re-canonicalises the parsed payload and compares.         |
//|                                                                  |
//| HMAC test vector (RFC 4231 case 1) — verify after any edit:      |
//|   key = 20 bytes of 0x0b, data = "Hi There"                      |
//|   HMAC-SHA256 = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e  |
//|                 9376c2e32cff7                                    |
//| (The server's own implementation is checked against this vector |
//| in tests/section17-a-bridge.ts.)                                |
//+------------------------------------------------------------------+

// Canonical number: integers as integers, otherwise 6 decimal places
// with trailing zeros (and a trailing dot) stripped — exactly the
// server's canonicalJson rule. MUST match, or the signature fails.
string CanonNum(double v)
{
   if(v == 0) return "0";
   string s = DoubleToString(v, 6);
   while(StringLen(s) > 0 && StringSubstr(s, StringLen(s) - 1, 1) == "0")
      s = StringSubstr(s, 0, StringLen(s) - 1);
   if(StringLen(s) > 0 && StringSubstr(s, StringLen(s) - 1, 1) == ".")
      s = StringSubstr(s, 0, StringLen(s) - 1);
   return s;
}

string HexEncode(const uchar &data[])
{
   string hex = "0123456789abcdef";
   string out = "";
   for(int i = 0; i < ArraySize(data); i++)
   {
      int b = data[i];
      out += StringSubstr(hex, (b >> 4) & 0xF, 1) + StringSubstr(hex, b & 0xF, 1);
   }
   return out;
}

string Sha256Hex(string s)
{
   uchar data[];
   StringToCharArray(s, data, 0, StringLen(s), CP_UTF8);
   uchar key[];
   uchar hash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, data, key, hash)) return "";
   return HexEncode(hash);
}

// HMAC-SHA256 (RFC 2104) built on CryptEncode(CRYPT_HASH_SHA256).
// MQL5 has no HMAC built-in, so ipad/opad are applied by hand. The
// key is the BridgeKey STRING bytes (the 48 hex chars as UTF-8) —
// exactly the server's HMAC key, never the decoded bytes.
string HmacSha256Hex(string key, string data)
{
   uchar k[];
   StringToCharArray(key, k, 0, StringLen(key), CP_UTF8);
   if(ArraySize(k) > 64)
   {
      uchar empty[];
      uchar hashed[];
      if(!CryptEncode(CRYPT_HASH_SHA256, k, empty, hashed)) return "";
      ArrayResize(k, ArraySize(hashed));
      ArrayCopy(k, hashed, 0, 0, WHOLE_ARRAY);
   }
   uchar block[64];
   ArrayInitialize(block, 0);
   ArrayCopy(block, k, 0, 0, MathMin(ArraySize(k), 64));
   uchar ipad[], opad[];
   ArrayResize(ipad, 64);
   ArrayResize(opad, 64);
   for(int i = 0; i < 64; i++)
   {
      ipad[i] = (uchar)(block[i] ^ 0x36);
      opad[i] = (uchar)(block[i] ^ 0x5c);
   }
   uchar dataBytes[];
   StringToCharArray(data, dataBytes, 0, StringLen(data), CP_UTF8);
   uchar innerInput[];
   ArrayResize(innerInput, 64 + ArraySize(dataBytes));
   ArrayCopy(innerInput, ipad, 0, 0, 64);
   ArrayCopy(innerInput, dataBytes, 64, 0, WHOLE_ARRAY);
   uchar empty[];
   uchar innerHash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, innerInput, empty, innerHash)) return "";
   uchar outerInput[];
   ArrayResize(outerInput, 64 + ArraySize(innerHash));
   ArrayCopy(outerInput, opad, 0, 0, 64);
   ArrayCopy(outerInput, innerHash, 64, 0, WHOLE_ARRAY);
   uchar outerHash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, outerInput, empty, outerHash)) return "";
   return HexEncode(outerHash);
}

// Persistent nonce, kept in a terminal GlobalVariable so it survives
// EA restarts, re-attaches and terminal restarts. A key rotation bumps
// NonceEpoch (EA input) and the counter restarts from 0 in the new
// epoch. If the counter is ever lost (terminal data folder wiped),
// rotate the bridge key in the Broker tab to start a fresh epoch.
string NonceVarName()  { return "JarvisBridge_Nonce_" + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)); }
string EpochVarName()  { return "JarvisBridge_Epoch_" + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)); }

long LoadNonce()
{
   int storedEpoch = GlobalVariableCheck(EpochVarName()) ? (int)GlobalVariableGet(EpochVarName()) : -1;
   if(storedEpoch != NonceEpoch)
   {
      GlobalVariableSet(EpochVarName(), NonceEpoch);
      GlobalVariableSet(NonceVarName(), 0);
      return 0;
   }
   if(!GlobalVariableCheck(NonceVarName())) return 0;
   return (long)GlobalVariableGet(NonceVarName());
}

long NextNonce()
{
   long n = LoadNonce() + 1;
   GlobalVariableSet(NonceVarName(), (double)n);
   return n;
}

string NewRequestId()
{
   return IntegerToString(TimeGMT()) + "-" + IntegerToString(GetTickCount()) + "-" + IntegerToString(MathRand());
}

// Build the signed envelope for one request. payloadJson MUST be the
// canonical payload string (sorted keys, CanonNum, no spaces). The
// requestId is returned via requestIdOut for the caller's logging.
string BuildAuthJson(string action, string payloadJson, long nonce, string &requestIdOut)
{
   string deviceId = IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN));
   string requestId = NewRequestId();
   requestIdOut = requestId;
   long issuedAt = (long)TimeGMT() * 1000;
   string payloadHash = Sha256Hex(payloadJson);
   string signing = action + "
" + requestId + "
" + deviceId + "
"
      + IntegerToString(nonce) + "
" + IntegerToString(NonceEpoch) + "
"
      + IntegerToString(issuedAt) + "
" + payloadHash;
   string signature = HmacSha256Hex(BridgeKey, signing);
   return StringFormat("{"requestId":"%s","deviceId":"%s","nonce":%s,"epoch":%s,"issuedAt":%s,"signature":"%s"}",
      requestId, deviceId, IntegerToString(nonce), IntegerToString(NonceEpoch), IntegerToString(issuedAt), signature);
}

// The WebRequest allow-list entry: scheme + host (+ port) ONLY, no path.
// MT5 matches the allow-list by origin - adding the full BridgeUrl with
// its /spaces/v2/trading-platform/actions path often fails to match.
string BaseOrigin() {
   int schemeEnd = StringFind(BridgeUrl, "://");
   if(schemeEnd < 0) return BridgeUrl;
   int pathStart = StringFind(BridgeUrl, "/", schemeEnd + 3);
   if(pathStart < 0) return BridgeUrl;
   return StringSubstr(BridgeUrl, 0, pathStart);
}

string WebHint(int err) {
   if(err == 4014)
      return "Hint: error 4014 usually means the URL is not allowed - in MT5 open Tools > Options > Expert Advisors, tick 'Allow WebRequest for listed URLs' and add ONLY the base origin '" + BaseOrigin() + "' (scheme + host, NO path - do NOT add the full BridgeUrl there; the full URL belongs only in the EA Inputs). Then restart the MT5 terminal or remove and re-attach this EA.";
   return "Hint: check Tools > Options > Expert Advisors ('Allow WebRequest' ticked and ONLY the base origin '" + BaseOrigin() + "' in the list - no path), that BridgeUrl/BridgeKey in the EA Inputs are filled in, and that this PC is online.";
}

// HTTP 1001 from WebRequest = MetaTrader could not connect / the request
// timed out. It is NOT an answer from the platform: the request never
// reached it, which is why 0 bytes come back and the response is (null).
string Hint1001() {
   return "Hint for HTTP 1001 (could not connect / timed out - the request NEVER reached the platform): "
      + "1) Allow-list: in MT5 open Tools > Options > Expert Advisors, tick 'Allow WebRequest for listed URLs' and add ONLY the base origin '" + BaseOrigin() + "' - scheme + host ONLY, NO path. Do NOT add the full BridgeUrl ending in /spaces/v2/trading-platform/actions there; that full URL belongs ONLY in the EA Inputs. "
      + "2) After adding it, restart the MT5 terminal (or remove this EA from the chart and re-attach it) - allow-list changes often do not take effect until then. "
      + "3) Check this PC is online and MT5 is a current build (Help > About) - a very old build or no internet makes every WebRequest return 1001. "
      + "4) Test WebRequest itself: allow 'https://www.google.com' in the same list and see if a request to a known site works - if that also returns 1001, the problem is this terminal / PC / firewall, not the platform, the Bridge URL or the Bridge Key.";
}

string DeinitReason(const int r) {
   switch(r) {
      case REASON_PROGRAM:    return "EA terminated";
      case REASON_REMOVE:     return "EA removed from chart";
      case REASON_RECOMPILE:  return "EA recompiled";
      case REASON_CHARTCHANGE: return "chart symbol/period changed";
      case REASON_CHARTCLOSE: return "chart closed";
      case REASON_PARAMETERS: return "EA inputs changed";
      case REASON_ACCOUNT:    return "account changed";
      case REASON_TEMPLATE:   return "chart template changed";
      case REASON_INITFAILED: return "OnInit failed";
      case REASON_CLOSE:      return "terminal closing";
   }
   return "unknown";
}

// Live status panel drawn at the top-left of the chart (Comment).
// If this panel is not visible, JarvisBridge is not running here.
void UpdateChartStatus(string state, string detail) {
   g_state  = state;
   g_detail = detail;
   string text = "=== JarvisBridge v1.12 - LIVE STATUS ===\n";
   text += "Status : " + state + "\n";
   text += "Detail : " + detail + "\n";
   text += "Account: " + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)) + " @ " + AccountInfoString(ACCOUNT_SERVER) + "\n";
   text += "Balance: " + DoubleToString(AccountInfoDouble(ACCOUNT_BALANCE), 2)
         + "   Equity: " + DoubleToString(AccountInfoDouble(ACCOUNT_EQUITY), 2)
         + "   Positions: " + IntegerToString(PositionsTotal()) + "\n";
   text += "BridgeUrl : " + UrlState() + "\n";
   text += "Allow-list: " + BaseOrigin() + "  <-- ONLY this in Tools > Options (no path)\n";
   text += "BridgeKey : " + KeyState() + "\n";
   text += "NonceEpoch: " + IntegerToString(NonceEpoch) + "   Next nonce: " + IntegerToString((int)(LoadNonce() + 1)) + "\n";
   text += "AllowLiveTrading: " + (AllowLiveTrading ? "true" : "false")
         + "   Sync every: " + IntegerToString(MathMax(2, SyncSeconds)) + "s\n";
   text += "Syncs: " + IntegerToString(g_attempts) + " attempts, "
         + IntegerToString(g_ok) + " OK, " + IntegerToString(g_failed) + " failed\n";
   text += "Last sync: " + g_lastSync
         + "   Last result: HTTP " + IntegerToString(g_lastHttp)
         + " / GetLastError " + IntegerToString(g_lastErr)
         + "   Consecutive failures: " + IntegerToString(g_consecFail) + "\n";
   if(g_lastHttp == 1001)
      text += "HTTP 1001 = MT5 could not connect / timed out - never reached the platform. See Experts.\n";
   text += "Full log: Toolbox > Experts tab, lines starting [JarvisBridge].";
   Comment(text);
}

string Post(string body, string tag) {
   char data[]; StringToCharArray(body, data, 0, StringLen(body), CP_UTF8);
   string hdrs = "Content-Type: application/json\r\n";
   // Retry connect failures (WebRequest -1 and HTTP 1001) up to 3 attempts
   // per call, logging EVERY attempt - a failure is never silent, and the
   // timer keeps calling this every SyncSeconds after that.
   int maxAttempts = 3;
   for(int attempt = 1; attempt <= maxAttempts; attempt++) {
      char result[]; string headers;
      ResetLastError();
      PrintFormat("[JarvisBridge] %s: POST %s (%d bytes) - attempt %d of %d", tag, BridgeUrl, StringLen(body), attempt, maxAttempts);
      int res = WebRequest("POST", BridgeUrl, hdrs, 8000, data, result, headers);
      int err = GetLastError();
      if(res == -1) {
         g_lastErr  = err;
         g_lastHttp = 0;
         PrintFormat("[JarvisBridge] %s: WebRequest FAILED - error %d (GetLastError). %s", tag, err, WebHint(err));
         if(attempt < maxAttempts) {
            PrintFormat("[JarvisBridge] %s: retrying - attempt %d of %d in 1 second. The EA keeps retrying and keeps logging; it does not fail silently.", tag, attempt + 1, maxAttempts);
            Sleep(1000);
            continue;
         }
         PrintFormat("[JarvisBridge] %s: still failing after %d attempts. The EA will try again on the next sync in %d seconds and keep logging every attempt.", tag, maxAttempts, (int)MathMax(2, SyncSeconds));
         return "";
      }
      if(res == 1001) {
         // 1001 is NOT a platform answer: MT5 could not connect / timed out,
         // so 0 bytes come back and the response prints as (null). Log the
         // GetLastError code ALONGSIDE the 1001 so the cause is visible.
         g_lastHttp = 1001;
         g_lastErr  = err;
         PrintFormat("[JarvisBridge] %s: WebRequest FAILED - HTTP 1001, GetLastError %d, %d bytes back. Response starts: (null) - MetaTrader could not connect / the request timed out; it never reached the platform.", tag, err, ArraySize(result));
         PrintFormat("[JarvisBridge] %s: %s", tag, Hint1001());
         PrintFormat("[JarvisBridge] %s: Allow-list entry (Tools > Options > Expert Advisors) must be ONLY: %s (base origin, no path). The full BridgeUrl stays ONLY in the EA Inputs: %s", tag, BaseOrigin(), BridgeUrl);
         if(attempt < maxAttempts) {
            PrintFormat("[JarvisBridge] %s: retrying - attempt %d of %d in 1 second. The EA keeps retrying and keeps logging; it does not fail silently.", tag, attempt + 1, maxAttempts);
            Sleep(1000);
            continue;
         }
         PrintFormat("[JarvisBridge] %s: still HTTP 1001 after %d attempts. The EA will try again on the next sync in %d seconds and keep logging every attempt - fix the base-origin allow-list above, then restart MT5 / re-attach the EA.", tag, maxAttempts, (int)MathMax(2, SyncSeconds));
         return "";
      }
      g_lastHttp = res;
      g_lastErr  = err;
      string resp = CharArrayToString(result, 0, ArraySize(result), CP_UTF8);
      string snippet = resp;
      if(ArraySize(result) == 0 || StringLen(snippet) == 0) snippet = "(empty - 0 bytes)";
      else {
         StringReplace(snippet, "\r", " ");
         StringReplace(snippet, "\n", " ");
         if(StringLen(snippet) > 180) snippet = StringSubstr(snippet, 0, 180) + "...";
      }
      PrintFormat("[JarvisBridge] %s: WebRequest answered - HTTP %d, GetLastError %d, %d bytes back. Response starts: %s", tag, res, err, ArraySize(result), snippet);
      return resp;
   }
   return "";
}

void SyncAccount() {
   g_attempts++;
   if(BridgeUrl == "" || BridgeKey == "") {
      g_failed++;
      g_lastSync = TimeToString(TimeLocal(), TIME_DATE|TIME_SECONDS);
      PrintFormat("[JarvisBridge] Sync #%d SKIPPED - cannot send: BridgeUrl is %s, BridgeKey is %s. Right-click the chart > Expert Advisors > Properties > Inputs, and paste BOTH values from the Broker tab.", g_attempts, BridgeUrl == "" ? "EMPTY" : "SET", BridgeKey == "" ? "EMPTY" : "SET");
      UpdateChartStatus("NOT CONFIGURED - INPUTS MISSING", "Paste BridgeUrl and BridgeKey into the EA inputs (see Experts)");
      return;
   }
   PrintFormat("[JarvisBridge] Sync #%d: sending account - login %I64d @ %s, balance %.2f, equity %.2f, positions %d",
      g_attempts, AccountInfoInteger(ACCOUNT_LOGIN), AccountInfoString(ACCOUNT_SERVER),
      AccountInfoDouble(ACCOUNT_BALANCE), AccountInfoDouble(ACCOUNT_EQUITY), PositionsTotal());
   UpdateChartStatus("SYNCING", "Sending the account read to the platform...");
   string pos = "";
   bool firstPos = true;
   for(int i = 0; i < PositionsTotal(); i++) {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0) continue;
      string sym = PositionGetString(POSITION_SYMBOL);
      string pair = sym;
      if(StringLen(sym) == 6) pair = StringSubstr(sym, 0, 3) + "/" + StringSubstr(sym, 3, 3);
      if(!firstPos) pos += ",";
      firstPos = false;
      // Canonical position object: keys sorted, numbers via CanonNum,
      // SL/TP null when unset (0) — must match the server's
      // canonicalJson exactly, or the signature fails.
      double sl = PositionGetDouble(POSITION_SL);
      double tp = PositionGetDouble(POSITION_TP);
      string slJson = (sl == 0) ? "null" : CanonNum(sl);
      string tpJson = (tp == 0) ? "null" : CanonNum(tp);
      pos += StringFormat("{\"currentPrice\":%s,\"direction\":\"%s\",\"entryPrice\":%s,\"lotSize\":%s,\"openedAt\":\"%s\",\"pair\":\"%s\",\"pnl\":%s,\"stopLoss\":%s,\"takeProfit\":%s,\"ticket\":\"%s\"}",
         CanonNum(PositionGetDouble(POSITION_PRICE_CURRENT)),
         PositionGetInteger(POSITION_TYPE) == POSITION_TYPE_BUY ? "buy" : "sell",
         CanonNum(PositionGetDouble(POSITION_PRICE_OPEN)),
         CanonNum(PositionGetDouble(POSITION_VOLUME)),
         TimeToString((datetime)PositionGetInteger(POSITION_TIME), TIME_DATE|TIME_SECONDS),
         pair, CanonNum(PositionGetDouble(POSITION_PROFIT)), slJson, tpJson,
         IntegerToString(ticket));
   }
   // Canonical sync payload: keys sorted (balance, equity, freeMargin,
   // leverage, login, margin, positions, server), login as a STRING
   // (v1.11 sent it as a bare number, which the server's shape would
   // have rejected). The bridge key is NEVER in the payload — it only
   // signs it (see BuildAuthJson).
   string payloadInner = StringFormat("\"balance\":%s,\"equity\":%s,\"freeMargin\":%s,\"leverage\":%s,\"login\":\"%s\",\"margin\":%s,\"positions\":[%s],\"server\":\"%s\"",
      CanonNum(AccountInfoDouble(ACCOUNT_BALANCE)), CanonNum(AccountInfoDouble(ACCOUNT_EQUITY)),
      CanonNum(AccountInfoDouble(ACCOUNT_MARGIN_FREE)), IntegerToString(AccountInfoInteger(ACCOUNT_LEVERAGE)),
      IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)),
      CanonNum(AccountInfoDouble(ACCOUNT_MARGIN)), pos, JsonEsc(AccountInfoString(ACCOUNT_SERVER)));
   string payloadJson = "{" + payloadInner + "}";
   string requestId = "";
   long nonce = NextNonce();
   string authJson = BuildAuthJson("bridgeSync", payloadJson, nonce, requestId);
   string body = "{\"action\":\"bridgeSync\",\"args\":{\"auth\":" + authJson + "," + payloadInner + "}}";
   string resp = Post(body, "sync");
   g_lastSync = TimeToString(TimeLocal(), TIME_DATE|TIME_SECONDS);
   if(resp == "") {
      g_failed++;
      g_consecFail++;
      if(g_lastHttp == 1001) {
         PrintFormat("[JarvisBridge] Sync #%d FAILED - HTTP 1001, GetLastError %d (consecutive failed syncs: %d). Not giving up: the EA will retry on the next sync in %d seconds and keep logging. Fix the base-origin allow-list (hint above), then restart MT5 / re-attach the EA.", g_attempts, g_lastErr, g_consecFail, (int)MathMax(2, SyncSeconds));
         UpdateChartStatus("CONNECTION FAILED - HTTP 1001", "MT5 could not connect / timed out - add ONLY the base origin to the WebRequest allow-list (see Experts)");
      } else {
         PrintFormat("[JarvisBridge] Sync #%d FAILED (consecutive failed syncs: %d). Not giving up: the EA will retry on the next sync in %d seconds and keep logging.", g_attempts, g_consecFail, (int)MathMax(2, SyncSeconds));
         UpdateChartStatus("SYNC FAILED - SEE EXPERTS TAB", "WebRequest did not reach the platform (error above)");
      }
   } else if(g_lastHttp >= 200 && g_lastHttp < 300) {
      g_ok++;
      g_consecFail = 0;
      UpdateChartStatus("RUNNING - SYNCED", "The platform received the account read");
   } else {
      g_failed++;
      g_consecFail = 0;
      PrintFormat("[JarvisBridge] Sync #%d: the platform answered HTTP %d - not a success. If it stays like this, the BridgeKey may not match the one in the Broker tab.", g_attempts, g_lastHttp);
      UpdateChartStatus("PLATFORM ERROR - HTTP " + IntegerToString(g_lastHttp), "The platform answered but rejected the sync (see Experts)");
   }
}

void PollOrders() {
   if(!AllowLiveTrading) return; // read-only phase: init already logged that polling is off; do not spam every tick
   if(BridgeUrl == "" || BridgeKey == "") {
      Print("[JarvisBridge] Poll skipped - BridgeUrl/BridgeKey missing (see the sync lines above).");
      return;
   }
   // v1.12: signed poll. The payload is just the login (as a string);
   // the bridge key never leaves the terminal — it only signs.
   string pollInner = StringFormat("\"login\":\"%s\"", IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)));
   string pollJson = "{" + pollInner + "}";
   string pollRequestId = "";
   long pollNonce = NextNonce();
   string pollAuth = BuildAuthJson("bridgePollOrders", pollJson, pollNonce, pollRequestId);
   string body = "{\"action\":\"bridgePollOrders\",\"args\":{\"auth\":" + pollAuth + "," + pollInner + "}}";
   string resp = Post(body, "poll");
   if(resp == "") return;
   // Minimal field extraction - orders arrive one object per line in "orders".
   // Fields used: id, pair, direction, lotSize, stopLossPrice, takeProfitPrice.
   int cursor = 0;
   bool found = false;
   while(true) {
      int idPos = StringFind(resp, "\"id\":", cursor); if(idPos < 0) break;
      int id = (int)StringToInteger(StringSubstr(resp, idPos + 5, 12));
      int pairPos = StringFind(resp, "\"pair\":\"", cursor); if(pairPos < 0) break;
      string pair = StringSubstr(resp, pairPos + 8, 7);
      int dirPos = StringFind(resp, "\"direction\":\"", cursor); if(dirPos < 0) break;
      string dir = StringSubstr(resp, dirPos + 13, 4);
      int lotPos = StringFind(resp, "\"lotSize\":", cursor); if(lotPos < 0) break;
      double lot = StringToDouble(StringSubstr(resp, lotPos + 10, 8));
      int slPos = StringFind(resp, "\"stopLossPrice\":", cursor);
      double sl = slPos >= 0 ? StringToDouble(StringSubstr(resp, slPos + 16, 12)) : 0;
      int tpPos = StringFind(resp, "\"takeProfitPrice\":", cursor);
      double tp = tpPos >= 0 ? StringToDouble(StringSubstr(resp, tpPos + 18, 12)) : 0;
      cursor = tpPos + 18;
      if(id <= 0 || lot <= 0) continue;
      found = true;
      string sym = Sym(pair);
      PrintFormat("[JarvisBridge] Executing polled order #%d: %s %s %.2f lots (SL %.5f, TP %.5f)", id, dir, pair, lot, sl, tp);
      bool ok = dir == "buy" ? trade.Buy(lot, sym, 0, sl, tp, "Jarvis council")
                             : trade.Sell(lot, sym, 0, sl, tp, "Jarvis council");
      PrintFormat("[JarvisBridge] Order #%d result: %s - %s", id, ok ? "filled" : "failed", trade.ResultRetcodeDescription());
      // v1.12: signed report. Payload keys sorted (message, orderId,
      // price, status, ticket); the bridge key only signs, never sent.
      string reportInner = StringFormat("\"message\":\"%s\",\"orderId\":%s,\"price\":%s,\"status\":\"%s\",\"ticket\":\"%s\"",
         JsonEsc(trade.ResultRetcodeDescription()), IntegerToString(id), CanonNum(trade.ResultPrice()),
         ok ? "filled" : "failed", IntegerToString(trade.ResultOrder()));
      string reportJson = "{" + reportInner + "}";
      string reportRequestId = "";
      long reportNonce = NextNonce();
      string reportAuth = BuildAuthJson("bridgeReportExecution", reportJson, reportNonce, reportRequestId);
      string report = "{\"action\":\"bridgeReportExecution\",\"args\":{\"auth\":" + reportAuth + "," + reportInner + "}}";
      Post(report, "report");
   }
   if(!found) Print("[JarvisBridge] Poll: no pending live orders.");
}

int OnInit() {
   Print("======================================================================");
   Print("[JarvisBridge] EA LOADED - JarvisBridge v1.12 is starting. If you can read this line, the EA IS running.");
   PrintFormat("[JarvisBridge] Chart           : %s, %s", Symbol(), EnumToString(Period()));
   PrintFormat("[JarvisBridge] Data folder     : %s", TerminalInfoString(TERMINAL_DATA_PATH));
   PrintFormat("[JarvisBridge] BridgeUrl       : %s", UrlState());
   PrintFormat("[JarvisBridge] Allow-list entry: %s  <-- add ONLY this (base origin, NO path) in Tools > Options > Expert Advisors; the full BridgeUrl above belongs ONLY in the EA Inputs", BaseOrigin());
   PrintFormat("[JarvisBridge] BridgeKey       : %s", KeyState());
   PrintFormat("[JarvisBridge] NonceEpoch      : %d (bump ONLY when the bridge key is rotated; next nonce %d)", NonceEpoch, (int)(LoadNonce() + 1));
   PrintFormat("[JarvisBridge] AllowLiveTrading: %s", AllowLiveTrading ? "true" : "false");
   PrintFormat("[JarvisBridge] SyncSeconds     : %d", SyncSeconds);
   PrintFormat("[JarvisBridge] Account login   : %I64d", AccountInfoInteger(ACCOUNT_LOGIN));
   PrintFormat("[JarvisBridge] Account server  : %s", AccountInfoString(ACCOUNT_SERVER));
   PrintFormat("[JarvisBridge] Account name    : %s", AccountInfoString(ACCOUNT_NAME));
   PrintFormat("[JarvisBridge] Balance %.2f - Equity %.2f - Leverage 1:%d - Open positions %d",
      AccountInfoDouble(ACCOUNT_BALANCE), AccountInfoDouble(ACCOUNT_EQUITY),
      (int)AccountInfoInteger(ACCOUNT_LEVERAGE), PositionsTotal());
   PrintFormat("[JarvisBridge] Terminal connected: %s - Algo Trading allowed: %s - EA trading allowed: %s",
      YesNo(TerminalInfoInteger(TERMINAL_CONNECTED) != 0),
      YesNo(TerminalInfoInteger(TERMINAL_TRADE_ALLOWED) != 0),
      YesNo(MQLInfoInteger(MQL_TRADE_ALLOWED) != 0));
   if(BridgeUrl == "")
      Print("[JarvisBridge] WARNING: BridgeUrl is EMPTY - nothing can sync. Paste the FULL Bridge URL from the Broker tab into the EA Inputs (right-click chart > Expert Advisors > Properties > Inputs), and add ONLY its base origin (scheme + host, no path) under Tools > Options > Expert Advisors.");
   if(BridgeKey == "")
      Print("[JarvisBridge] WARNING: BridgeKey is EMPTY - nothing can sync. Paste the Bridge Key from the Broker tab into the EA Inputs.");
   if(AccountInfoInteger(ACCOUNT_LOGIN) == 0)
      Print("[JarvisBridge] WARNING: MT5 is not logged in to any account (login 0) - log in to your FundedNext account first.");
   if(TerminalInfoInteger(TERMINAL_TRADE_ALLOWED) == 0)
      Print("[JarvisBridge] WARNING: Algo Trading appears OFF - click the 'Algo Trading' button on the MT5 toolbar so it is ON/green, or this EA cannot run.");
   if(!AllowLiveTrading)
      Print("[JarvisBridge] Read-only mode: order polling is DISABLED (AllowLiveTrading=false). The EA will only sync the account - that is expected for the test phase.");
   int secs = (int)MathMax(2, SyncSeconds);
   bool timerOk = EventSetTimer(secs);
   PrintFormat("[JarvisBridge] Timer: %s (sync every %d seconds)", timerOk ? "started" : "FAILED to start", secs);
   UpdateChartStatus("LOADED", "First sync running now - watch the Experts tab");
   Print("[JarvisBridge] Running the first sync now...");
   SyncAccount();
   Print("[JarvisBridge] Init done. Live status is shown at the top-left of this chart; the full log is here in Experts.");
   Print("======================================================================");
   return(INIT_SUCCEEDED);
}

void OnDeinit(const int reason) {
   PrintFormat("[JarvisBridge] EA STOPPED - reason %d (%s). Syncs this run: %d attempts, %d OK, %d failed.", reason, DeinitReason(reason), g_attempts, g_ok, g_failed);
   EventKillTimer();
   Comment("");
}

void OnTimer() { SyncAccount(); PollOrders(); }

void OnTick() {
   if(g_firstTick) return;
   g_firstTick = true;
   PrintFormat("[JarvisBridge] First tick received on %s - the EA is live on this chart.", Symbol());
   UpdateChartStatus(g_state, g_detail);
}
//+------------------------------------------------------------------+
