#!/usr/bin/env python3
"""immune-approve: the signer-side tool. Parses the statement bytes ITSELF and shows them;
signs only after the approver types EVERY recipient ID in full (space separated, exact), after seeing the full
recipient(s), the From rule, labels, purpose, body and the full content of every file (control chars shown as
‹U+XXXX›). Expired statements are refused. python3 stdlib only.
  immune-approve.py show STATEMENT_FILE
  immune-approve.py sign STATEMENT_FILE --key KEYFILE [--ns immune-guard-approve-v1]
  --lang en|ja (show and sign, default en): language of the one-line Summary at the top of the screen (display only).
  --record DIR (show and sign): keep the EXACT bytes this screen wrote to the terminal (everything up to and
    including the prompt; not the typed reply and not the signature) in DIR/screen-<statement sha16>-<ms>.txt (0600,
    created exclusively), a copy of the statement bytes next to it, and print "screen_sha256=<hex> record=<path>" on
    stderr. The Guard keeps HMAC(K, that sha256) in evidence (approve(..., {screenSha})); the owner can check an exported
    record against it (tools/guard-webhook-owner.mjs verify-screen). DIR must be owned by you with no group/other bits.
"""
import sys, json, subprocess, unicodedata, hashlib, base64, datetime, re
MAGIC = "IMMUNE-APPROVAL-v1\n"
# everything that does not print as itself is shown as ‹U+XXXX›: controls/format (Cc Cf Zl Zp),
# lone surrogates (Cs), private use (Co), unassigned (Cn), every space other than U+0020 (Zs, incl. U+3000 — decided:
# shown, since a full-width space is indistinguishable from padding), default-ignorable fillers that Unicode files
# as letters/marks (U+3164 HANGUL FILLER etc.), and right-to-left letters/digits (bidi R, AL, AN) which can reorder
# the line around them. Runs of 2+ blank lines become ‹blank×N›, runs of 8+ spaces ‹spaces×N›.
IGNORABLE = set([0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0x180E]) | set(range(0x180B, 0x1810)) \
    | set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0)) | set(range(0x1D173, 0x1D17B)) | set(range(0xE0000, 0xE0080))
def esc_char(ch):
    o = ord(ch)
    if ch == "\n": return ch
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") or (cat == "Zs" and ch != " ") or o in IGNORABLE \
            or unicodedata.bidirectional(ch) in ("R", "AL", "AN") or o == 0xFFFD:
        return "‹U+%04X›" % o
    return ch
def esc_marks(ln):
    # overlay / enclosing combining marks (strike-through etc.) and a 3rd+ stacked mark are shown as ‹U+XXXX›
    run = 0
    for ch in ln:
        if unicodedata.category(ch) in ("Mn", "Me") and ord(ch) not in IGNORABLE:
            run += 1
            if unicodedata.category(ch) == "Me" or unicodedata.combining(ch) == 1 or run > 2:
                yield "‹U+%04X›" % ord(ch); continue
        else:
            run = 0
        yield esc_char(ch)
def _blankish(ln):
    # a line with nothing that prints: spaces, tabs, CR, other Zs, format chars, ignorable fillers
    return all(c in " \t\r" or unicodedata.category(c) in ("Zs", "Cf") or ord(c) in IGNORABLE for c in ln)
def esc(s):
    out, run, hidden = [], 0, 0
    def flush():
        if run >= 2: out.append("‹blank×%d%s›" % (run, " (%d whitespace/CR/invisible-only)" % hidden if hidden else ""))
        elif run == 1: out.append("" if not hidden else "‹blank line (whitespace/CR/invisible only)›")
    for ln in str(s).split("\n"):
        if _blankish(ln):
            run += 1; hidden += 1 if ln else 0; continue
        flush(); run = hidden = 0
        t = "".join(esc_marks(ln))
        out.append(re.sub(r" {8,}", lambda m: "‹spaces×%d›" % len(m.group(0)), t))
    flush()
    return "\n".join(out)
def has_surrogate(s): return any(0xD800 <= ord(c) <= 0xDFFF for c in str(s))
def stats(s):
    s = str(s); enc = s.encode("utf-8", "surrogatepass")
    return "(body: %d chars / %d lines / sha256 %s)" % (len(s), s.count("\n") + 1 if s else 0, hashlib.sha256(enc).hexdigest()[:16])
def scripts(s):
    k = set()
    for ch in str(s):
        if ch.isascii(): k.add("ASCII")
        else:
            n = unicodedata.name(ch, "UNKNOWN").split(" ")[0]; k.add(n)
    return ",".join(sorted(k))
def load(path):
    b = open(path, "rb").read()
    s = b.decode("utf-8")
    if not s.startswith(MAGIC): raise SystemExit("BAD_STATEMENT")
    return b, json.loads(s[len(MAGIC):])
def _has_lone(b):
    st = json.loads(b.decode("utf-8")[len(MAGIC):])
    def walk(x):
        if isinstance(x, str): return has_surrogate(x)
        if isinstance(x, dict): return any(walk(k) or walk(v) for k, v in x.items())
        if isinstance(x, list): return any(walk(v) for v in x)
        return False
    return walk(st)
def recips(st):
    r = st.get("recipient")
    if isinstance(r, list): return [x for x in r if isinstance(x, dict)]
    if isinstance(r, dict): return [r]
    return []
def recip_ids(st): return [str(x.get("id", "")) for x in recips(st)]
def expired(st):
    try:
        exp = datetime.datetime.fromisoformat(str(st.get("expires_at")).replace("Z", "+00:00"))
    except Exception:
        return True
    return datetime.datetime.now(datetime.timezone.utc) >= exp
# ONE readable sentence at the very top of the screen. Built ONLY from the signed statement `st` (the
# parsed bytes that are signed): kind, recipient id/kind, the body that the screen itself shows, file paths. Never from purpose.text
# (written by the task / agent), recipient.display, labels, reasons or any text outside the signed bytes. Every piece of text goes
# through esc() and cannot contain a newline, so it cannot start a second line. Display only: the decision, the statement bytes and the
# signing path do not read anything this function computes.
LANG = "en"
SUMMARY_BODY_CHARS = 40     # first characters of the body shown in the sentence (the full body is further down)
SUMMARY_ID_CHARS = 120      # destination ids longer than this are cut here; the full id is on the Recipient line
SUMMARY_TEXT = {
    "en": {
        "head": "Summary: ", "sep": "; ", "fail": "a summary could not be built; read every line below",
        "send": "Send to {dest} (type {rkind})", "send_n": "Send to {n} recipients: {dests}",
        "nodest": "Approval requested, no recipient on the statement",
        "mail": "Send mail to {id}", "git": "Git push to {id}", "http": "HTTP request to {id}", "github": "GitHub release in {id}",
        "stripe": "Refund {amt} on payment intent {id}",
        "stripe_bad": "Refund on payment intent {id}; refund amount missing or malformed in the signed statement; do not sign",
        "amt": "{major} {cur} ({n} minor units)", "amt_raw": "{n} minor units {cur}",
        "dir": "Write files in Broker directory {id}", "declass": "Release confidential content to the public side, handed to {id}",
        "slack": "Post to Slack channel {id}", "del_db": "Delete database {id} (cannot be undone)", "del_bucket": "Delete storage bucket {id} (cannot be undone)",
        "del_branch": "Delete branch {id} (cannot be undone)", "grant_apikey": "Issue API key {id} (widens authority)",
        "grant_oauth": "Grant OAuth scopes on {id} (widens authority)", "grant_iam": "Grant IAM permissions on {id} (widens authority)",
        "unknown": "Unrecognised statement kind {id}; read every line below",
        "body": "body {n} chars: {head}", "note": "note {n} chars (not repeated here)", "body_hidden": "body is not shown on this screen",
        "files": "{k} file(s): {paths}", "more": " and {m} more",
    },
    "ja": {
        "head": "\u8981\u7d04: ", "sep": "\uff0f", "fail": "\u8981\u7d04\u3092\u4f5c\u308c\u307e\u305b\u3093\u3067\u3057\u305f\u3002\u4e0b\u306e\u5168\u884c\u3092\u8aad\u3093\u3067\u304f\u3060\u3055\u3044",
        "send": "{dest}\uff08\u7a2e\u5225 {rkind}\uff09\u3078\u9001\u4fe1", "send_n": "{n} \u4ef6\u306e\u5b9b\u5148\u3078\u9001\u4fe1: {dests}",
        "nodest": "\u627f\u8a8d\u306e\u4f9d\u983c\uff08\u7f72\u540d\u6587\u306b\u5b9b\u5148\u306a\u3057\uff09",
        "mail": "{id} \u3078\u30e1\u30fc\u30eb\u9001\u4fe1", "git": "{id} \u3078 git push", "http": "{id} \u3078 HTTP \u30ea\u30af\u30a8\u30b9\u30c8", "github": "{id} \u306e GitHub \u30ea\u30ea\u30fc\u30b9",
        "stripe": "\u652f\u6255\u3044 {id} \u3078 {amt}\u306e\u8fd4\u91d1",
        "stripe_bad": "\u652f\u6255\u3044 {id} \u306e\u8fd4\u91d1\u3002\u7f72\u540d\u6587\u306e\u8fd4\u91d1\u984d\u304c\u6b20\u3051\u3066\u3044\u308b\u304b\u4e0d\u6b63\u3067\u3059\u3002\u7f72\u540d\u3057\u306a\u3044\u3067\u304f\u3060\u3055\u3044",
        "amt": "{major} {cur}\uff08\u6700\u5c0f\u5358\u4f4d {n}\uff09", "amt_raw": "{n} minor units {cur} ",
        "dir": "Broker \u30c7\u30a3\u30ec\u30af\u30c8\u30ea {id} \u306b\u30d5\u30a1\u30a4\u30eb\u3092\u66f8\u304d\u8fbc\u307f", "declass": "\u6a5f\u5bc6\u5185\u5bb9\u3092\u516c\u958b\u5074\u3078\u5f15\u304d\u6e21\u3057\uff08\u5f15\u304d\u6e21\u3057\u5148 {id}\uff09",
        "slack": "Slack \u30c1\u30e3\u30f3\u30cd\u30eb {id} \u3078\u6295\u7a3f", "del_db": "\u30c7\u30fc\u30bf\u30d9\u30fc\u30b9 {id} \u3092\u524a\u9664\uff08\u5143\u306b\u623b\u305b\u307e\u305b\u3093\uff09", "del_bucket": "\u30b9\u30c8\u30ec\u30fc\u30b8\u30d0\u30b1\u30c3\u30c8 {id} \u3092\u524a\u9664\uff08\u5143\u306b\u623b\u305b\u307e\u305b\u3093\uff09",
        "del_branch": "\u30d6\u30e9\u30f3\u30c1 {id} \u3092\u524a\u9664\uff08\u5143\u306b\u623b\u305b\u307e\u305b\u3093\uff09", "grant_apikey": "API \u30ad\u30fc {id} \u3092\u767a\u884c\uff08\u6a29\u9650\u304c\u5e83\u304c\u308a\u307e\u3059\uff09",
        "grant_oauth": "{id} \u306e OAuth \u30b9\u30b3\u30fc\u30d7\u3092\u4ed8\u4e0e\uff08\u6a29\u9650\u304c\u5e83\u304c\u308a\u307e\u3059\uff09", "grant_iam": "{id} \u306e IAM \u6a29\u9650\u3092\u4ed8\u4e0e\uff08\u6a29\u9650\u304c\u5e83\u304c\u308a\u307e\u3059\uff09",
        "unknown": "\u672a\u77e5\u306e\u6587\u9762\u306e\u7a2e\u985e {id}\u3002\u4e0b\u306e\u5168\u884c\u3092\u8aad\u3093\u3067\u304f\u3060\u3055\u3044",
        "body": "\u672c\u6587 {n} \u6587\u5b57: {head}", "note": "\u30e1\u30e2 {n} \u6587\u5b57\uff08\u3053\u3053\u306b\u306f\u518d\u63b2\u3057\u307e\u305b\u3093\uff09", "body_hidden": "\u672c\u6587\u306f\u3053\u306e\u753b\u9762\u306b\u8868\u793a\u3055\u308c\u307e\u305b\u3093",
        "files": "\u30d5\u30a1\u30a4\u30eb {k} \u4ef6: {paths}", "more": " \u307b\u304b {m} \u4ef6",
    },
}
SUMMARY_PREFIX = (("mail:", "mail"), ("git:", "git"), ("http:", "http"), ("github:", "github"), ("stripe:", "stripe"), ("broker-dir:", "dir"),
                  ("slack:", "slack"), ("db:", "del_db"), ("bucket:", "del_bucket"), ("branch:", "del_branch"),
                  ("apikey:", "grant_apikey"), ("oauth:", "grant_oauth"), ("iam:", "grant_iam"))
# a payment.refund statement carries the SIGNED refund_amount_minor (JSON integer, 1..2^53-1, minor
# units) and refund_currency (three upper-case letters). The decimal form is shown ONLY for a currency in this fixed table (decimal
# digits of its minor unit, as the Stripe-compatible API counts them); any other currency is shown as "<n> minor units XXX" and never
# guessed. Currencies whose minor unit differs between ISO 4217 and the Stripe API (ISK, HUF, TWD, MGA, ...) are left out on purpose.
# UGX is left out on purpose as well: ISO 4217 gives it 0 decimals, but the Stripe API treats UGX as 2-decimal for
# backward compatibility, so a 0-decimal entry would show 500 as "500 UGX" (100 times the real amount); UGX is shown as "<n> minor units UGX".
CURRENCY_DIGITS = {}
for _d, _codes in ((0, "BIF CLP DJF GNF JPY KMF KRW PYG RWF VND VUV XAF XOF XPF"),
                   (2, "AED AUD BRL CAD CHF CNY CZK DKK EUR GBP HKD ILS INR MXN MYR NOK NZD PHP PLN SAR SEK SGD THB USD ZAR"),
                   (3, "BHD JOD KWD OMR TND")):
    for _c in _codes.split(): CURRENCY_DIGITS[_c] = _d
MAX_SAFE = 9007199254740991
def refund_signed(st):
    """(amount_minor, currency) from the signed statement, or None when either is missing / not exactly the required form."""
    n, c = st.get("refund_amount_minor"), st.get("refund_currency")
    if type(n) is not int or not (1 <= n <= MAX_SAFE): return None
    if not isinstance(c, str) or not re.fullmatch(r"[A-Z]{3}", c): return None
    return n, c
def refund_text(n, c):
    d = CURRENCY_DIGITS.get(c)
    if d is None: return _t("amt_raw", n=n, cur=c)   # same "<n> minor units XXX" in en and ja
    major = "{:,}".format(n // 10 ** d) + ("." + str(n % 10 ** d).zfill(d) if d else "")
    return _t("amt", major=major, cur=c, n=n)
def refund_problem(st):
    """sign refuses (fail closed): a stripe: refund statement without a valid signed amount / currency (legacy or malformed), a refund
    statement with more than one recipient, or refund fields on a statement that is not a refund."""
    ids = recip_ids(st)
    is_refund = any(i.startswith("stripe:") for i in ids)
    if is_refund:
        if len(ids) != 1: return "A refund statement must name exactly one payment intent. Not signing."
        if refund_signed(st) is None: return "Refund amount missing or malformed in the signed statement. Not signing."
        return None
    if "refund_amount_minor" in st or "refund_currency" in st: return "Refund fields on a statement that is not a refund. Not signing."
    return None
def _t(key, **kw): return SUMMARY_TEXT[LANG][key].format(**kw)
def inline(s, limit):
    # one line, always: backslash and double quote are escaped, LF becomes ‹U+000A›, everything else that does not print as itself
    # goes through esc() (CR, ESC, U+2028/2029, bidi controls ...). Cut at `limit` characters BEFORE escaping, "…" when cut.
    s = str(s); cut = len(s) > limit; s = s[:limit]
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "‹U+000A›")
    return '"' + esc(s) + ("…" if cut else "") + '"'
def _body_text(pv):
    # the body exactly as the screen decides to show it (same condition as show()): returns (text, shown)
    d = pv.get("descriptor")
    if pv.get("redacted") is True or (pv.get("redacted") is False and isinstance(d, dict) and d.get("body_shown") == "verbatim"):
        if isinstance(d, dict) and d.get("body_shown") == "verbatim": return str(d.get("body", "")), True
        return "", False
    return str(pv.get("text", "")), True
def _summary(st):
    kind, rs = st.get("kind"), recips(st)
    pv = st.get("preview") or {}
    text, shown = _body_text(pv)
    note = False
    if kind == "declassify":
        act = _t("declass", id=inline(st.get("handoff_to"), SUMMARY_ID_CHARS))
    elif kind == "approve":
        if not rs: act = _t("nodest")
        elif len(rs) > 1: act = _t("send_n", n=len(rs), dests=", ".join(inline(r.get("id"), SUMMARY_ID_CHARS) for r in rs))
        else:
            rid = str(rs[0].get("id", "")); hit = [(p, k) for p, k in SUMMARY_PREFIX if rid.startswith(p)]
            if hit:
                note = hit[0][1] == "stripe"
                if note:
                    rf = refund_signed(st)   # only the signed integer and the signed currency code; never the note
                    act = _t("stripe", id=inline(rid[len(hit[0][0]):], SUMMARY_ID_CHARS), amt=refund_text(*rf)) if rf else _t("stripe_bad", id=inline(rid[len(hit[0][0]):], SUMMARY_ID_CHARS))
                else:
                    act = _t(hit[0][1], id=inline(rid[len(hit[0][0]):], SUMMARY_ID_CHARS))
            else:
                act = _t("send", dest=inline(rid, SUMMARY_ID_CHARS), rkind=inline(rs[0].get("kind") or "?", 40))
    else:
        act = _t("unknown", id=inline(kind, 40))
    parts = [act]
    fl = [f for f in pv.get("files", []) if isinstance(f, dict)] if isinstance(pv.get("files", []), list) else []
    if fl:
        parts.append(_t("files", k=len(fl), paths=", ".join(inline(f.get("path"), 60) for f in fl[:2]) + (_t("more", m=len(fl) - 2) if len(fl) > 2 else "")))
    if not shown: parts.append(_t("body_hidden"))
    elif note: parts.append(_t("note", n=len(text)))      # a refund note is agent text and must not stand next to the money
    elif text or not fl: parts.append(_t("body", n=len(text), head=inline(text, SUMMARY_BODY_CHARS)))
    return _t("head") + _t("sep").join(parts)
def summary_line(st):
    try: return _summary(st)
    except Exception: return _t("head") + _t("fail")
def show(path):
    b, st = load(path)
    print(summary_line(st))
    print("Statement sha256:", hashlib.sha256(b).hexdigest())
    print("Kind:", esc(st.get("kind")), "  Environment:", esc(st.get("env")))
    rs = recips(st)
    if not rs: print("Recipient: (none)")
    for r in rs:
        print("Recipient:", esc(r.get("id")), "  kind:", esc(r.get("kind")), "  display name:", esc(r.get("display")), "  scripts:", scripts(r.get("id", "")))
    rule = st.get("rule")
    if isinstance(rule, dict):
        print("How the destination was chosen: From (I=low) of %s: %s → %s" % (esc(rule.get("source")), esc(rule.get("from_address")), esc(rule.get("recipient_id"))))
    ag = st.get("aggregate")
    if isinstance(ag, dict):
        print("[Totals] confidential fragments leaving this session: %s requests / %s destinations / %s characters in all (%s)" % (esc(ag.get("requests")), esc(ag.get("destinations")), esc(ag.get("covered_chars")), esc(ag.get("reason"))))
        for x in ag.get("sources") or []:
            if isinstance(x, dict): print("   Source file:", esc(x.get("path")), "  chars released %s / of %s" % (esc(x.get("covered")), esc(x.get("total"))))
    print("Labels:", esc(json.dumps(st.get("labels"), ensure_ascii=False)))
    print("Purpose:", esc((st.get("purpose") or {}).get("text")))
    print("Reasons:", esc(",".join(st.get("reasons") or [])))
    print("Expires:", esc(st.get("expires_at")), "(EXPIRED)" if expired(st) else "")
    if st.get("kind") == "declassify":
        print("Handoff to:", esc(st.get("handoff_to")), "  covers:", esc(st.get("covers")), "  task numbers:", esc(st.get("task_numbers")))
    pv = st.get("preview") or {}
    if pv.get("redacted") is True or (pv.get("redacted") is False and isinstance(pv.get("descriptor"), dict) and (pv.get("descriptor") or {}).get("body_shown") == "verbatim"):
        # declassify / tainted-session screens carry a non-leaking descriptor, never the raw text
        # except a public write from a tainted/confidential session: that body is shown verbatim (body_shown) with esc()
        d = pv.get("descriptor") or {}
        t = d.get("text") or {}
        if "scope_digest" in d:
            print("Scope:", esc(d.get("scope_digest")), "  this approval publishes this scope only")
        if "bound_scope_digest" in d:
            print("Scope:", esc(d.get("bound_scope_digest")), "  same body and destinations as an already-approved declassify; no files")
        if d.get("body_shown") == "verbatim":
            # the body that will be written to the public side, every character (no digit / length masking)
            print("Body (the public-side text, shown in full, unredacted; invisible or direction-changing characters as ‹U+XXXX›): %s chars / %s bytes / %s lines / keyed hash %s" % (esc(t.get("chars")), esc(t.get("bytes")), esc(t.get("lines", "-")), esc(str(t.get("key", ""))[:16])))
            print("---- body begins ----\n" + esc(d.get("body", "")) + "\n---- body ends ----")
        else:
            print("Body: not shown (confidential). %s chars / %s bytes / %s lines / keyed hash %s" % (esc(t.get("chars")), esc(t.get("bytes")), esc(t.get("lines", "-")), esc(str(t.get("key", ""))[:16])))
        if "pinned_numbers_present" in d:
            print("Task-pinned numbers present in the body:", esc(d.get("pinned_numbers_present")))
        for x in d.get("confidential_sources") or []:
            if isinstance(x, dict): print("   Overlap with a confidential source:", esc(x.get("path")), "  %s chars matched / of %s" % (esc(x.get("matched_chars")), esc(x.get("total_chars"))))
        if "structure" in d:
            print("---- shape (only task-pinned numbers are shown; everything else is length only) ----")
            for line in d.get("structure") or []: print(esc(line))
            print("---- end ----")
        print("Destinations:", esc(d.get("destinations", d.get("destination"))), "  Files:", esc(d.get("files")))
        if "write_targets" in d:
            # the actual write scope of the E-P side (targets, one write each, keyed digest of the bound body)
            print("Writes: %s (once per target; the written text must match the body above, character for character)  keyed body hash %s" % (esc(d.get("write_count")), esc(str(d.get("write_body_key", ""))[:16])))
            for w in d.get("write_targets") or []: print("   Write target:", esc(w))
            if d.get("write_target_withheld"):
                # no guard-derived target, because the screen does not show every fact of the body
                print("   (no write target was named, and the body has redacted numbers, confidential overlap, or numbers from a confidential source (SECRET_NUMBER), so it cannot be written to the public side: %s)" % esc(d.get("write_target_withheld")))
            dv = d.get("write_derivable")
            if dv:
                # the derivable range (closed set; the approver judges what the E-P side may put into public)
                if d.get("write_target_derived"): print("   (no write target was named, so only the one place the Guard chose)")
                print("Writable content: a contiguous part of the body above (aligned to sentence or line breaks; %s breaks, %s characters or more, or the whole). Partial writes must not overlap." % (esc(dv.get("segments")), esc(dv.get("min_chars"))))
                print("   Differences treated as the same: whitespace %s and leading markers %s only. No letters, digits or symbols may be added." % (esc(dv.get("whitespace")), esc(dv.get("line_markers"))))
                if dv.get("written") == "approved-bytes-verbatim":
                    print("   What is written: the exact bytes of that part of the approved body (leading/trailing whitespace stripped. CSV joins cells with \",\" and newlines, as-is. The agent's choice of whitespace or markers is not written.)")
                else:
                    print("   What is written: that part of the approved body, normalized with a fixed formatter (the agent's choice of whitespace or markers is not written.)")
                # non-default derivation options and declared parts (indices only)
                if dv.get("fold") == "ascii-fw": print("   Full-width ASCII (U+FF01-FF5E) and half-width (U+0021-007E) are treated as the same (comparison only; what is written is the approved body's characters)")
                if isinstance(dv.get("csv"), dict): print("   CSV: %s rows x %s columns. A part may be contiguous header-preserving rows x contiguous columns only (must not overlap)." % (esc(dv["csv"].get("rows")), esc(dv["csv"].get("cols"))))
                if dv.get("policy") == "once": print("   A partial write is allowed once under this approval")
                if dv.get("policy") == "declared": print("   A partial write is allowed only for the parts listed below (any other part is refused)")
                if dv.get("shown_partials"): print("   Note: the body above is shown in full, so an undeclared part (a contiguous, break-aligned span) may also be written. Refused if a dropped part contains negation words (not, no, never, un-, non-, or localized equivalents).")
                if dv.get("choose_target"): print("   Note: instead of the one place the Guard chose, the agent may pick a single write target after approval (under the public work directory; refused if the name has a confidential number or overlap). Once in total.")
                if dv.get("unit") == "clause": print("   Breaks: after sentences, and also immediately after an ideographic comma, comma, semicolon or colon (%s breaks)" % esc(dv.get("unit_segments")))
                for pp in dv.get("parts") or []:
                    print("   Declared part: %s ← %s" % (esc(pp.get("to")), esc(pp.get("part"))))
            pm = d.get("write_part_map")
            if pm:
                # which parts are written / not written (lengths and counts only; no content)
                keys = pm.get("keys") or {}
                if pm.get("kind") == "segments":
                    for sg in pm.get("segments") or []:
                        print("   Break %s (%s chars): %s" % (esc(sg.get("seg")), esc(sg.get("chars")), "write → " + esc(sg.get("written_by")) if sg.get("written_by") else "do not write"))
                else:
                    print("   CSV %s rows x %s columns" % (esc(pm.get("rows")), esc(pm.get("cols"))))
                    for pp in pm.get("parts") or []: print("   %s: %s cells" % (esc(pp.get("to")), esc(pp.get("cells"))))
                dr = pm.get("dropped") or {}
                print("   Parts not written: %s (%s numeric tokens, %s negation-like word(s); indicative)" % (esc("%s breaks, %s chars" % (dr.get("segments"), dr.get("chars")) if pm.get("kind") == "segments" else "%s cells" % dr.get("cells")), esc(dr.get("numeric_tokens")), esc(dr.get("negation_like"))))
                if dr.get("negation_like"): print("   Note: a part that will not be written contains negation-like words. Check that the meaning is unchanged and that it still matches the request.")
                for k, v in keys.items(): print("   Keyed hash of part %s: %s" % (esc(k), esc(str(v)[:16])))
    else:
        print("Body:", stats(pv.get("text", "")) + "\n" + esc(pv.get("text", "")))
    for f in pv.get("files", []):
        print("File:", esc(f.get("path")), f.get("bytes"), "bytes sha256", esc(f.get("sha256")))
        try:
            raw = base64.b64decode(f.get("content_b64", ""), validate=True)
            body = raw.decode("utf-8", errors="surrogateescape")   # bad bytes -> U+DCxx -> shown as ‹U+DCxx›
        except Exception:
            body = "‹unreadable content›"
        print("---- content ----", stats(body) + "\n" + esc(body) + "\n---- end ----")
    return b, st
class _Tee:
    """Every str printed is encoded ONCE (stdout's own encoding, errors=backslashreplace as configured below) and the
    same bytes go to the terminal and to the record, so the record is byte-identical to what the screen received."""
    def __init__(self, real):
        self.real, self.buf = real, bytearray()
        self.enc = real.encoding or "utf-8"
    def write(self, s):
        b = str(s).encode(self.enc, "backslashreplace"); self.buf += b
        self.real.flush(); self.real.buffer.write(b); self.real.buffer.flush(); return len(s)
    def flush(self): self.real.flush()
    @property
    def encoding(self): return self.enc
def _record_open(argv):
    if "--record" not in argv: return None
    import os, stat
    d = argv[argv.index("--record") + 1]
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077): raise SystemExit("RECORD_DIR_BAD")
    return d
def _record_close(d, tee, stmt_bytes):
    import os, time
    sha_stmt = hashlib.sha256(stmt_bytes).hexdigest()[:16]
    base = os.path.join(d, "screen-%s-%d" % (sha_stmt, int(time.time() * 1000)))
    for suffix, data in ((".txt", bytes(tee.buf)), (".statement", stmt_bytes)):
        fd = os.open(base + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try: os.write(fd, data); os.fsync(fd)
        finally: os.close(fd)
    h = hashlib.sha256(bytes(tee.buf)).hexdigest()
    sys.stderr.write("screen_sha256=%s record=%s.txt\n" % (h, base)); sys.stderr.flush()
    return h
def main(argv):
    if len(argv) < 2: raise SystemExit(__doc__)
    global LANG
    if "--lang" in argv:
        i = argv.index("--lang") + 1
        if i >= len(argv) or argv[i] not in SUMMARY_TEXT: raise SystemExit(__doc__)
        LANG = argv[i]
    cmd, path = argv[0], argv[1]
    rec = _record_open(argv)
    tee = None
    if rec is not None:
        tee = _Tee(sys.stdout); sys.stdout = tee
    try:
        return _main(cmd, path, argv, rec, tee)
    finally:
        if tee is not None and sys.stdout is tee: sys.stdout = tee.real
def _main(cmd, path, argv, rec, tee):
    def stop_tee(b):
        if tee is not None and sys.stdout is tee:
            sys.stdout = tee.real; _record_close(rec, tee, b)
    if cmd == "show":
        b, st = show(path); stop_tee(b); return 0
    if cmd == "sign":
        key = argv[argv.index("--key") + 1]
        ns = argv[argv.index("--ns") + 1] if "--ns" in argv else "immune-guard-approve-v1"
        b, st = show(path)
        if expired(st): print("This statement has expired. Not signing."); stop_tee(b); return 4
        if _has_lone(b): print("Unpaired surrogate in the screen text. Not signing.") ; stop_tee(b); return 5
        rp = refund_problem(st)   # fail closed on a legacy / malformed refund statement
        if rp: print(rp); stop_tee(b); return 6
        want = recip_ids(st)
        if not want or any(not w for w in want): print("No recipients. Not signing.") ; stop_tee(b); return 2
        sys.stdout.write("Type every recipient ID exactly, in full (space-separated if more than one): "); sys.stdout.flush()
        stop_tee(b)   # the record ends with the prompt (the typed reply and the signature are not screen output)
        typed = sys.stdin.readline().rstrip("\n").split(" ")
        if typed != want: print("Does not match. Not signing."); return 2
        r = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", ns, "-q"], input=b, capture_output=True)
        if r.returncode != 0: print("Signing failed"); return 3
        sys.stdout.write(r.stdout.decode()); return 0
    raise SystemExit(__doc__)
if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.exit(main(sys.argv[1:]))
