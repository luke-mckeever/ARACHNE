"""Phone number modules: what the number itself says (offline), IPQualityScore phone reputation, Veriphone,
and two free spam-number sources for US numbers (FTC Do Not Call complaints, SkipCalls)."""
import re
import urllib.parse

from .. import phone as P
from ..registry import ModuleError, NotFound, module

PH = ["phone"]
NEED_CC = ("This number has no country code. Scan it as +<country code><number> (for example +44 7700 900123), "
           "or choose a default country in Settings > Pivoting.")


def _country(value):
    """ISO code of the number's country, for sources that want one."""
    i = P.info(value)
    return i["countries"][0] if i["countries"] else None


@module("phone_info", "Phone Number Analysis", types=PH, provider="local", category="Phone",
        local_ok=True, sample="+44 20 7946 0958",
        desc="Works offline, no key: country and calling code, national number, whether the length is possible "
             "for that country, toll-free/premium hints, plus links to messaging apps and caller-ID sites.")
def phone_info(e, ctx, r):
    i = P.info(e.value)
    if not i["e164"]:
        r.kv("Number", e.value)
        r.kv("Country", "Unknown - no country code")
        r.kv("Note", NEED_CC)
        r.tag("no-country-code")
        q = urllib.parse.quote(f'"{e.value}"')
        r.link("Google", f"https://www.google.com/search?q={q}")
        return
    r.kv("E.164", i["e164"])
    r.kv("International", P.pretty(e.value))
    r.kv("Calling code", f"+{i['cc']}" if i["cc"] else "Not an assigned country code")
    r.kv("Country", i["country"])
    if len(i["countries"]) > 1:
        r.kv("Shared by", ", ".join(f"{P.country_name(c)} ({c})" for c in i["countries"]))
    elif i["countries"]:
        r.kv("ISO code", i["countries"][0])
    r.kv("National number", i["national"])
    if i["possible"] is not None:
        lo, hi = i["expected"] or (None, None)
        exp = (f"{lo} digits" if lo == hi else f"{lo}-{hi} digits") if lo else ""
        r.kv("Possible number", "Yes" if i["possible"] else
             (f"No - numbers here have {exp} after the country code" if exp else "No"))
        if not i["possible"]:
            r.tag("impossible-number")
    r.kv("Number type", i["kind"])
    if i["kind"]:
        r.tag(i["kind"].lower().replace(" ", "-"))
    if i["kind"] == "Premium rate":
        r.set_verdict("suspicious", 40)
    digits = e.value.lstrip("+")
    q = urllib.parse.quote(f'"{e.value}" OR "{P.pretty(e.value)}"')
    r.link("WhatsApp", f"https://wa.me/{digits}")
    r.link("Telegram", f"https://t.me/+{digits}")
    r.link("Truecaller", f"https://www.truecaller.com/search/{(i['countries'] or ['us'])[0].lower()}/{digits}")
    r.link("Sync.ME", f"https://sync.me/search/?number={digits}")
    r.link("Tellows (spam reports)", f"https://www.tellows.com/num/%2B{digits}")
    r.link("Google", f"https://www.google.com/search?q={q}")
    r.data = i


@module("ipqs_phone", "IPQualityScore Phone Reputation", types=PH, provider="ipqs", keys=["ipqs"], key_required=True,
        rate=30, category="Phone", sample="+18005551234",
        desc="Fraud score, recent abuse, spammer and leak flags, VOIP/prepaid, carrier, line type and location.")
def ipqs_phone(e, ctx, r):
    key = ctx.need("ipqs")
    if not e.value.startswith("+"):
        raise NotFound(NEED_CC)
    params = {"strictness": 1}
    cc = _country(e.value)
    if cc:
        params["country[]"] = cc
    d = ctx.get_json(f"https://ipqualityscore.com/api/json/phone/{key}/{urllib.parse.quote(e.value.lstrip('+'))}",
                     params=params)
    if not d.get("success", True):
        msg = str(d.get("message") or "Lookup failed")
        if "key" in msg.lower() or "access" in msg.lower() or "credit" in msg.lower():
            # a key problem IPQS reports itself: show its own words, not "API key not configured"
            raise ModuleError(f"IPQualityScore: {msg} - check the IPQualityScore key in Settings > API Keys")
        raise NotFound(msg)
    r.data = d
    r.kv("Valid", d.get("valid"))
    r.kv("Fraud score", d.get("fraud_score"))
    r.kv("Formatted", d.get("formatted"))
    r.kv("Line type", d.get("line_type"))
    r.kv("Carrier", d.get("carrier"))
    r.kv("Location", ", ".join(x for x in (d.get("city"), d.get("region"), d.get("country")) if x and x != "N/A"))
    r.kv("Time zone", d.get("timezone"))
    r.kv("Active", d.get("active"))
    r.kv("Active status", d.get("active_status"))
    if d.get("name") and d.get("name") not in ("N/A", "Unknown"):
        r.kv("Name on record", d.get("name"))
    flags = (("recent_abuse", "Recent abuse", "recent-abuse"), ("spammer", "Spammer", "spammer"),
             ("risky", "Risky", "risky"), ("leaked", "Leaked", "leaked"), ("VOIP", "VoIP", "voip"),
             ("prepaid", "Prepaid", "prepaid"), ("do_not_call", "Do not call list", "do-not-call"),
             ("tcpa_blacklist", "TCPA blacklist", "tcpa-blacklist"))
    for k, label, tag in flags:
        r.kv(label, d.get(k))
        if d.get(k) is True:
            r.tag(tag)
    if d.get("valid") is False:
        r.tag("invalid-number")
    score = d.get("fraud_score")
    if d.get("recent_abuse") or (score is not None and score >= 85):
        r.set_verdict("malicious", max(score or 0, 85))
    elif d.get("spammer") or d.get("risky") or (score is not None and score >= 75):
        r.set_verdict("suspicious", max(score or 0, 60))
    elif d.get("valid") and score is not None:
        r.set_verdict("clean", score)
    for em in (d.get("associated_email_addresses") or {}).get("emails") or []:
        r.add("email", em, "associated_email", pivot=False)
    r.link("IPQualityScore", "https://www.ipqualityscore.com/free-phone-number-lookup")


@module("veriphone", "Veriphone", types=PH, keys=["veriphone"], key_required=True, rate=30, category="Phone",
        sample="+14155552671",
        desc="Is the number valid, its carrier, line type (mobile, landline, VoIP, toll-free…), region and formats.")
def veriphone(e, ctx, r):
    key = ctx.need("veriphone")
    if not e.value.startswith("+"):
        raise NotFound(NEED_CC)
    d = ctx.get_json("https://api.veriphone.io/v2/verify", params={"phone": e.value},
                     headers={"Authorization": f"Bearer {key}"}, notfound=(404,))
    if d.get("status") not in (None, "success"):
        raise NotFound(str(d.get("message") or d.get("status")))
    r.data = d
    r.kv("Valid", d.get("phone_valid"))
    r.kv("Line type", d.get("phone_type"))
    r.kv("Carrier", d.get("carrier"))
    r.kv("Region", d.get("phone_region"))
    r.kv("Country", f"{d.get('country')} ({d.get('country_code')})" if d.get("country") else None)
    r.kv("International", d.get("international_number"))
    r.kv("Local", d.get("local_number"))
    r.kv("E.164", d.get("e164"))
    if d.get("phone_valid") is False:
        r.tag("invalid-number")
    if d.get("phone_type"):
        r.tag(str(d["phone_type"]).lower().replace(" ", "-"))


# ---------------------------------------------------------------- free spam-number sources (US numbers)
FTC_DAYS = 14   # daily FTC files looked at (weekdays only, so about 10 files)
FTC_URL = "https://www.ftc.gov/sites/default/files/DNC_Complaint_Numbers_{day}.csv"
_ftc_missing = {}   # day -> time a 404 was seen (no file for weekends and holidays)


def us_number(value):
    """'+12025550123' -> '2025550123' for NANP numbers, else None."""
    v = str(value or "")
    return v[2:] if v.startswith("+1") and len(v) == 12 else None


def _ftc_col(header, *words):
    for i, h in enumerate(header):
        hl = h.strip().lower()
        if all(w in hl for w in words):
            return i
    return None


def ftc_parse(resp):
    """One FTC daily CSV -> {10-digit number: [complaints, robocalls, {subject: n}, {state: n}]}."""
    import csv
    import io
    text = resp.body.decode("utf-8", "replace") if isinstance(resp.body, bytes) else str(resp.body)
    rows = csv.reader(io.StringIO(text))
    header = next(rows, None) or []
    num = _ftc_col(header, "phone")
    if num is None:
        raise ValueError("FTC file has no phone number column")
    subj, robo, state = _ftc_col(header, "subject"), _ftc_col(header, "robocall"), _ftc_col(header, "state")
    out = {}
    for row in rows:
        if len(row) <= num:
            continue
        d = re.sub(r"\D", "", row[num])
        if len(d) == 11 and d.startswith("1"):
            d = d[1:]
        if len(d) != 10:
            continue
        x = out.setdefault(d, [0, 0, {}, {}])
        x[0] += 1
        if robo is not None and len(row) > robo and row[robo].strip().upper().startswith("Y"):
            x[1] += 1
        for col, bucket in ((subj, x[2]), (state, x[3])):
            if col is not None and len(row) > col and row[col].strip():
                k = row[col].strip()[:80]
                bucket[k] = bucket.get(k, 0) + 1
    return out


@module("ftc_dnc", "FTC Do Not Call Complaints", types=PH, provider="ftc", rate=60, category="Phone",
        sample="+18005551234", pivot=False,
        desc="US numbers only, no key: how often people reported this number to the US Federal Trade Commission "
             "for unwanted or robocalls in the last two weeks (FTC's daily public complaint lists; not verified, "
             "and caller IDs can be spoofed).")
def ftc_dnc(e, ctx, r):
    import datetime as dt
    import time
    num = us_number(e.value)
    if not num:
        raise NotFound("FTC complaints only cover US and Canadian (+1) numbers")
    today = dt.datetime.now(dt.timezone.utc).date()
    total = robo = files = 0
    days, subjects, states = [], {}, {}
    for i in range(FTC_DAYS):
        day = (today - dt.timedelta(days=i)).isoformat()
        if time.time() - _ftc_missing.get(day, 0) < 6 * 3600:
            continue
        try:
            data = ctx.feed(FTC_URL.format(day=day), ftc_parse, ttl=24 * 3600, timeout=60)
        except Exception as ex:  # no file that day (weekend/holiday) or not published yet
            if getattr(ex, "status", None) in (403, 404):
                _ftc_missing[day] = time.time()
                continue
            if files:
                continue
            raise
        files += 1
        hit = data.get(num)
        if hit:
            total += hit[0]
            robo += hit[1]
            days.append(day)
            for src, dst in ((hit[2], subjects), (hit[3], states)):
                for k, n in src.items():
                    dst[k] = dst.get(k, 0) + n
    if not files:
        raise NotFound("No FTC complaint files could be read")
    r.kv("Daily lists checked", files)
    if not total:
        r.kv("Complaints", 0)
        r.kv("Note", "Not reported to the FTC in the last two weeks")
        r.link("FTC Do Not Call data", "https://www.ftc.gov/DNCData")
        return
    r.kv("Complaints", total)
    r.kv("Robocalls", robo)
    r.kv("Reported on", f"{len(days)} day(s), latest {days[0]}, earliest {days[-1]}")
    top = sorted(subjects.items(), key=lambda kv: -kv[1])
    r.kv("Subjects", ", ".join(f"{k} ({n})" for k, n in top[:5]))
    r.kv("Reported from", ", ".join(k for k, _ in sorted(states.items(), key=lambda kv: -kv[1])[:8]))
    r.table("Complaints by subject", ["Subject", "Complaints"], [[k, n] for k, n in top], limit=30)
    r.tag("ftc-complaints")
    if robo:
        r.tag("robocall")
    r.set_verdict("malicious" if total >= 10 else "suspicious", min(95, 40 + 5 * total))
    r.link("FTC Do Not Call data", "https://www.ftc.gov/DNCData")
    r.link("Report a call to the FTC", "https://donotcall.gov/report.html")


SKIPCALLS_KIND = {   # SkipCalls category -> (what it means, verdict, score)
    "scam": ("Scam calls", "suspicious", 70),
    "finance": ("Unwanted finance / loan calls", "suspicious", 40),
    "adv": ("Advertising / telemarketing", "suspicious", 40),
    "collectors": ("Debt collectors", "suspicious", 35),
    "polls": ("Polls / surveys", "suspicious", 30),
    "shop": ("Shop / sales calls", "suspicious", 30),
    "positive": ("Rated positively by users", "clean", 0),
    "company": ("A company's number", None, None),
    "neutral": ("Rated neutral by users", None, None),
    "other": ("Listed, other category (often legitimate businesses)", None, None),
    "unknown": ("Listed without a category (often legitimate businesses)", None, None),
}


@module("skipcalls", "SkipCalls Spam Check", types=PH, rate=30, category="Phone", sample="+18005551234",
        desc="US numbers only, no key: is this number in SkipCalls' database of about 9 million reported numbers, "
             "and as what (scam, telemarketing, debt collector, survey...).")
def skipcalls(e, ctx, r):
    num = us_number(e.value)
    if not num:
        raise NotFound("SkipCalls only covers US and Canadian (+1) numbers")
    d = ctx.get_json(f"https://spam.skipcalls.com/check/{num}")
    r.data = d
    if not d.get("is_spam"):
        r.kv("Listed", False)
        r.kv("Note", "Not in SkipCalls' database of reported numbers")
        r.link("SkipCalls", "https://skipcalls.com/")
        return
    cat = str(d.get("status_description") or "unknown").lower()
    what, verdict, score = SKIPCALLS_KIND.get(cat, (cat.capitalize(), None, None))
    r.kv("Listed", True)
    r.kv("Category", what)
    r.kv("SkipCalls category", cat)
    r.tag(f"skipcalls-{cat}")
    if verdict:
        r.set_verdict(verdict, score)
    if verdict == "suspicious":
        r.tag("spam")
    r.link("SkipCalls", "https://skipcalls.com/")
