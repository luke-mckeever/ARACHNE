"""Phone numbers from any country: detection, E.164 normalisation and the country behind a calling code.

No third-party library: a table of every ITU-T E.164 country calling code with the length range of the national
number that follows it. The lengths are deliberately generous - "possible", not "valid" - so a real number is never
refused; the keyed sources (IPQualityScore, Veriphone) give the authoritative answer.
"""
import re

# calling code -> (ISO 3166 codes, min national digits, max national digits, English name)
# Non-geographic codes (international freephone, satellite, ...) use the pseudo-code "XX".
CODES = {
    "1": ("US CA", 10, 10, "United States / Canada (NANP)"),
    "7": ("RU KZ", 10, 10, "Russia / Kazakhstan"),
    "20": ("EG", 8, 10, "Egypt"), "27": ("ZA", 9, 9, "South Africa"), "30": ("GR", 10, 10, "Greece"),
    "31": ("NL", 9, 9, "Netherlands"), "32": ("BE", 8, 9, "Belgium"), "33": ("FR", 9, 9, "France"),
    "34": ("ES", 9, 9, "Spain"), "36": ("HU", 8, 9, "Hungary"), "39": ("IT VA", 6, 11, "Italy"),
    "40": ("RO", 9, 9, "Romania"), "41": ("CH", 9, 9, "Switzerland"), "43": ("AT", 4, 13, "Austria"),
    "44": ("GB GG JE IM", 7, 10, "United Kingdom"), "45": ("DK", 8, 8, "Denmark"), "46": ("SE", 7, 13, "Sweden"),
    "47": ("NO SJ", 5, 8, "Norway"), "48": ("PL", 9, 9, "Poland"), "49": ("DE", 5, 13, "Germany"),
    "51": ("PE", 8, 9, "Peru"), "52": ("MX", 10, 10, "Mexico"), "53": ("CU", 6, 8, "Cuba"),
    "54": ("AR", 10, 11, "Argentina"), "55": ("BR", 10, 11, "Brazil"), "56": ("CL", 9, 9, "Chile"),
    "57": ("CO", 8, 10, "Colombia"), "58": ("VE", 10, 10, "Venezuela"), "60": ("MY", 8, 10, "Malaysia"),
    "61": ("AU CX CC", 5, 9, "Australia"), "62": ("ID", 8, 12, "Indonesia"), "63": ("PH", 8, 10, "Philippines"),
    "64": ("NZ", 8, 10, "New Zealand"), "65": ("SG", 8, 8, "Singapore"), "66": ("TH", 8, 9, "Thailand"),
    "81": ("JP", 9, 10, "Japan"), "82": ("KR", 7, 11, "South Korea"), "84": ("VN", 9, 10, "Vietnam"),
    "86": ("CN", 7, 12, "China"), "90": ("TR", 10, 10, "Turkey"), "91": ("IN", 10, 10, "India"),
    "92": ("PK", 9, 10, "Pakistan"), "93": ("AF", 9, 9, "Afghanistan"), "94": ("LK", 9, 9, "Sri Lanka"),
    "95": ("MM", 7, 10, "Myanmar"), "98": ("IR", 10, 10, "Iran"),
    "211": ("SS", 9, 9, "South Sudan"), "212": ("MA EH", 9, 9, "Morocco"), "213": ("DZ", 8, 9, "Algeria"),
    "216": ("TN", 8, 8, "Tunisia"), "218": ("LY", 8, 10, "Libya"), "220": ("GM", 7, 7, "Gambia"),
    "221": ("SN", 9, 9, "Senegal"), "222": ("MR", 8, 8, "Mauritania"), "223": ("ML", 8, 8, "Mali"),
    "224": ("GN", 8, 9, "Guinea"), "225": ("CI", 8, 10, "Côte d'Ivoire"), "226": ("BF", 8, 8, "Burkina Faso"),
    "227": ("NE", 8, 8, "Niger"), "228": ("TG", 8, 8, "Togo"), "229": ("BJ", 8, 10, "Benin"),
    "230": ("MU", 7, 8, "Mauritius"), "231": ("LR", 7, 9, "Liberia"), "232": ("SL", 8, 8, "Sierra Leone"),
    "233": ("GH", 9, 9, "Ghana"), "234": ("NG", 8, 10, "Nigeria"), "235": ("TD", 8, 8, "Chad"),
    "236": ("CF", 8, 8, "Central African Republic"), "237": ("CM", 8, 9, "Cameroon"), "238": ("CV", 7, 7, "Cape Verde"),
    "239": ("ST", 7, 7, "São Tomé and Príncipe"), "240": ("GQ", 9, 9, "Equatorial Guinea"), "241": ("GA", 7, 8, "Gabon"),
    "242": ("CG", 9, 9, "Republic of the Congo"), "243": ("CD", 9, 9, "DR Congo"), "244": ("AO", 9, 9, "Angola"),
    "245": ("GW", 7, 9, "Guinea-Bissau"), "246": ("IO", 7, 7, "Diego Garcia"), "247": ("AC", 4, 5, "Ascension Island"),
    "248": ("SC", 7, 7, "Seychelles"), "249": ("SD", 9, 9, "Sudan"), "250": ("RW", 9, 9, "Rwanda"),
    "251": ("ET", 9, 9, "Ethiopia"), "252": ("SO", 7, 9, "Somalia"), "253": ("DJ", 8, 8, "Djibouti"),
    "254": ("KE", 9, 10, "Kenya"), "255": ("TZ", 9, 9, "Tanzania"), "256": ("UG", 9, 9, "Uganda"),
    "257": ("BI", 8, 8, "Burundi"), "258": ("MZ", 8, 9, "Mozambique"), "260": ("ZM", 9, 9, "Zambia"),
    "261": ("MG", 9, 9, "Madagascar"), "262": ("RE YT", 9, 9, "Réunion / Mayotte"), "263": ("ZW", 5, 10, "Zimbabwe"),
    "264": ("NA", 6, 10, "Namibia"), "265": ("MW", 7, 9, "Malawi"), "266": ("LS", 8, 8, "Lesotho"),
    "267": ("BW", 7, 8, "Botswana"), "268": ("SZ", 8, 8, "Eswatini"), "269": ("KM", 7, 7, "Comoros"),
    "290": ("SH TA", 4, 5, "Saint Helena"), "291": ("ER", 7, 7, "Eritrea"), "297": ("AW", 7, 7, "Aruba"),
    "298": ("FO", 6, 6, "Faroe Islands"), "299": ("GL", 6, 6, "Greenland"),
    "350": ("GI", 8, 8, "Gibraltar"), "351": ("PT", 9, 9, "Portugal"), "352": ("LU", 4, 11, "Luxembourg"),
    "353": ("IE", 7, 9, "Ireland"), "354": ("IS", 7, 9, "Iceland"), "355": ("AL", 6, 9, "Albania"),
    "356": ("MT", 8, 8, "Malta"), "357": ("CY", 8, 8, "Cyprus"), "358": ("FI AX", 5, 12, "Finland"),
    "359": ("BG", 6, 9, "Bulgaria"), "370": ("LT", 8, 8, "Lithuania"), "371": ("LV", 8, 8, "Latvia"),
    "372": ("EE", 7, 10, "Estonia"), "373": ("MD", 8, 8, "Moldova"), "374": ("AM", 8, 8, "Armenia"),
    "375": ("BY", 9, 10, "Belarus"), "376": ("AD", 6, 9, "Andorra"), "377": ("MC", 8, 9, "Monaco"),
    "378": ("SM", 6, 10, "San Marino"), "380": ("UA", 9, 9, "Ukraine"), "381": ("RS", 6, 12, "Serbia"),
    "382": ("ME", 8, 8, "Montenegro"), "383": ("XK", 8, 8, "Kosovo"), "385": ("HR", 6, 9, "Croatia"),
    "386": ("SI", 8, 8, "Slovenia"), "387": ("BA", 8, 9, "Bosnia and Herzegovina"), "389": ("MK", 8, 8, "North Macedonia"),
    "420": ("CZ", 9, 9, "Czechia"), "421": ("SK", 9, 9, "Slovakia"), "423": ("LI", 7, 9, "Liechtenstein"),
    "500": ("FK", 5, 5, "Falkland Islands"), "501": ("BZ", 7, 7, "Belize"), "502": ("GT", 8, 8, "Guatemala"),
    "503": ("SV", 7, 11, "El Salvador"), "504": ("HN", 8, 8, "Honduras"), "505": ("NI", 8, 8, "Nicaragua"),
    "506": ("CR", 8, 8, "Costa Rica"), "507": ("PA", 7, 8, "Panama"), "508": ("PM", 6, 6, "Saint Pierre and Miquelon"),
    "509": ("HT", 8, 8, "Haiti"), "590": ("GP BL MF", 9, 9, "Guadeloupe"), "591": ("BO", 8, 8, "Bolivia"),
    "592": ("GY", 7, 7, "Guyana"), "593": ("EC", 8, 9, "Ecuador"), "594": ("GF", 9, 9, "French Guiana"),
    "595": ("PY", 6, 9, "Paraguay"), "596": ("MQ", 9, 9, "Martinique"), "597": ("SR", 6, 7, "Suriname"),
    "598": ("UY", 8, 8, "Uruguay"), "599": ("CW BQ", 7, 8, "Curaçao / Caribbean Netherlands"),
    "670": ("TL", 7, 8, "Timor-Leste"), "672": ("NF AQ", 5, 6, "Norfolk Island / Antarctica"), "673": ("BN", 7, 7, "Brunei"),
    "674": ("NR", 7, 7, "Nauru"), "675": ("PG", 7, 8, "Papua New Guinea"), "676": ("TO", 5, 7, "Tonga"),
    "677": ("SB", 5, 7, "Solomon Islands"), "678": ("VU", 5, 7, "Vanuatu"), "679": ("FJ", 7, 7, "Fiji"),
    "680": ("PW", 7, 7, "Palau"), "681": ("WF", 6, 6, "Wallis and Futuna"), "682": ("CK", 5, 5, "Cook Islands"),
    "683": ("NU", 4, 7, "Niue"), "685": ("WS", 5, 7, "Samoa"), "686": ("KI", 5, 8, "Kiribati"),
    "687": ("NC", 6, 6, "New Caledonia"), "688": ("TV", 5, 7, "Tuvalu"), "689": ("PF", 6, 8, "French Polynesia"),
    "690": ("TK", 4, 7, "Tokelau"), "691": ("FM", 7, 7, "Micronesia"), "692": ("MH", 7, 7, "Marshall Islands"),
    "800": ("XX", 8, 8, "International Freephone"), "808": ("XX", 8, 8, "International Shared Cost"),
    "850": ("KP", 6, 10, "North Korea"), "852": ("HK", 8, 9, "Hong Kong"), "853": ("MO", 8, 8, "Macau"),
    "855": ("KH", 8, 9, "Cambodia"), "856": ("LA", 8, 10, "Laos"), "870": ("XX", 9, 9, "Inmarsat (satellite)"),
    "878": ("XX", 10, 12, "Universal Personal Telecommunications"), "880": ("BD", 6, 10, "Bangladesh"),
    "881": ("XX", 8, 12, "Global Mobile Satellite (Iridium, Globalstar, Thuraya…)"),
    "882": ("XX", 6, 12, "International Networks"), "883": ("XX", 6, 12, "International Networks"),
    "886": ("TW", 7, 9, "Taiwan"), "960": ("MV", 7, 7, "Maldives"), "961": ("LB", 7, 8, "Lebanon"),
    "962": ("JO", 8, 9, "Jordan"), "963": ("SY", 8, 9, "Syria"), "964": ("IQ", 8, 10, "Iraq"),
    "965": ("KW", 7, 8, "Kuwait"), "966": ("SA", 8, 9, "Saudi Arabia"), "967": ("YE", 7, 9, "Yemen"),
    "968": ("OM", 8, 8, "Oman"), "970": ("PS", 8, 9, "Palestine"), "971": ("AE", 8, 9, "United Arab Emirates"),
    "972": ("IL", 8, 9, "Israel"), "973": ("BH", 8, 8, "Bahrain"), "974": ("QA", 7, 10, "Qatar"),
    "975": ("BT", 7, 8, "Bhutan"), "976": ("MN", 8, 8, "Mongolia"), "977": ("NP", 8, 10, "Nepal"),
    "979": ("XX", 9, 9, "International Premium Rate"), "992": ("TJ", 9, 9, "Tajikistan"), "993": ("TM", 8, 8, "Turkmenistan"),
    "994": ("AZ", 9, 9, "Azerbaijan"), "995": ("GE", 9, 9, "Georgia"), "996": ("KG", 9, 9, "Kyrgyzstan"),
    "998": ("UZ", 9, 9, "Uzbekistan"),
}

# NANP (+1) area codes outside the United States.
NANP = {
    "CA": "204 226 236 249 250 257 263 289 306 343 354 365 367 368 382 387 403 416 418 428 431 437 438 450 460 468 474 "
          "506 514 519 548 579 581 584 587 600 604 613 639 647 672 683 705 709 742 753 778 780 782 807 819 825 867 873 "
          "879 902 905 942",
    "BS": "242", "BB": "246", "AI": "264", "AG": "268", "VG": "284", "VI": "340", "KY": "345", "BM": "441", "GD": "473",
    "TC": "649", "JM": "658 876", "MS": "664", "MP": "670", "GU": "671", "AS": "684", "SX": "721", "LC": "758",
    "DM": "767", "VC": "784", "PR": "787 939", "DO": "809 829 849", "TT": "868", "KN": "869",
}
NANP_AREA = {a: iso for iso, codes in NANP.items() for a in codes.split()}
NANP_TOLL_FREE = {"800", "833", "844", "855", "866", "877", "888"}

# country names for ISO codes that share a calling code (the others are in CODES)
NAMES = {
    "US": "United States", "CA": "Canada", "RU": "Russia", "KZ": "Kazakhstan", "GB": "United Kingdom", "GG": "Guernsey",
    "JE": "Jersey", "IM": "Isle of Man", "VA": "Vatican City", "SJ": "Svalbard and Jan Mayen", "CX": "Christmas Island",
    "CC": "Cocos (Keeling) Islands", "EH": "Western Sahara", "RE": "Réunion", "YT": "Mayotte", "TA": "Tristan da Cunha",
    "AX": "Åland Islands", "GP": "Guadeloupe", "BL": "Saint Barthélemy", "MF": "Saint Martin", "CW": "Curaçao",
    "BQ": "Caribbean Netherlands", "NF": "Norfolk Island", "AQ": "Antarctica", "BS": "Bahamas", "BB": "Barbados",
    "AI": "Anguilla", "AG": "Antigua and Barbuda", "VG": "British Virgin Islands", "VI": "US Virgin Islands",
    "KY": "Cayman Islands", "BM": "Bermuda", "GD": "Grenada", "TC": "Turks and Caicos Islands", "JM": "Jamaica",
    "MS": "Montserrat", "MP": "Northern Mariana Islands", "GU": "Guam", "AS": "American Samoa", "SX": "Sint Maarten",
    "LC": "Saint Lucia", "DM": "Dominica", "VC": "Saint Vincent and the Grenadines", "PR": "Puerto Rico",
    "DO": "Dominican Republic", "TT": "Trinidad and Tobago", "KN": "Saint Kitts and Nevis", "IT": "Italy",
    "NO": "Norway", "AU": "Australia", "MA": "Morocco", "FI": "Finland", "SH": "Saint Helena",
}
UK_CROWN = {"1481": "GG", "1534": "JE", "1624": "IM"}

# Trunk prefix dialled before a national number (stripped when the default country is added). Most countries use 0.
TRUNK = {"US": "1", "CA": "1", "RU": "8", "KZ": "8", "BY": "8", "LT": "8", "HU": "06", "MN": "0"}
NO_TRUNK = set("ES PT DK NO GR IT VA SM LU MT CY IS EE LV PL CZ SK SG HK MO QA BH KW OM CR PA GT SV HN NI MX FO GL "
               "AD MC LI CU DO PR JM BS BB TT".split())

# every ISO code -> calling code (for the "default country" setting)
ISO_CC = {}
for _cc, (_isos, *_r) in CODES.items():
    for _iso in _isos.split():
        if _iso != "XX":
            ISO_CC.setdefault(_iso, _cc)
for _iso in NANP:
    ISO_CC[_iso] = "1"

_RE_EXT = re.compile(r"\s*(?:;?ext(?:ension)?\.?|x|#|;)\s*\d{1,6}$", re.I)
_RE_SHAPE = re.compile(r"^\+?[\d\s().\-\u00a0\u2010-\u2015]+$")
_RE_DATE = re.compile(r"^(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{4})$")
_RE_DOTTED = re.compile(r"^\d{1,3}(?:\.\d{1,3}){2,}$")


def country_name(iso):
    if iso in NAMES:
        return NAMES[iso]
    for isos, _a, _b, name in CODES.values():
        if isos.split()[0] == iso:
            return name
    return iso


def countries():
    """[(iso, name, calling code)] sorted by name, for pickers."""
    return sorted(((iso, country_name(iso), cc) for iso, cc in ISO_CC.items()), key=lambda x: x[1])


def split_cc(digits):
    """'447700900123' -> ('44', '7700900123'); (None, digits) when no calling code matches."""
    for n in (1, 2, 3):
        if digits[:n] in CODES:
            return digits[:n], digits[n:]
    return None, digits


def _clean(raw):
    """Strip tel: and extensions; return (international?, digits) or None when it isn't shaped like a phone number."""
    s = str(raw or "").strip().strip("\"'")
    s = re.sub(r"^(?:tel|callto|sms|whatsapp):(?://)?", "", s, flags=re.I).strip()
    s = s.split(";", 1)[0]  # tel: URI parameters (;ext=12, ;phone-context=...)
    s = _RE_EXT.sub("", s)
    if not s or not _RE_SHAPE.match(s) or _RE_DATE.match(s.strip()) or _RE_DOTTED.match(s.strip()):
        return None
    if s.count("+") > 1 or ("+" in s and not s.lstrip().startswith("+")):
        return None
    intl = s.lstrip().startswith("+")
    if intl:
        s = s.replace("(0)", "")  # "+44 (0)20 ..." - the trunk 0 is never dialled after the country code
    digits = re.sub(r"\D", "", s)
    if not intl and digits.startswith("00") and len(digits) > 9:
        intl, digits = True, digits[2:]
    return intl, digits, s


def parse(raw, region=None, strict=True):
    """Return the normalised number or None. International numbers become E.164 ('+447700900123');
    national ones get the default country's code when `region` (ISO code) is given, else stay as dialled digits."""
    c = _clean(raw)
    if not c:
        return None
    intl, digits, s = c
    formatted = bool(re.search(r"[\s().\-]", s.strip()))
    if intl:
        if not 7 <= len(digits) <= 15:
            return None
        return "+" + digits
    # national number: bare digit strings need 8+ digits (shorter ones look like usernames / ids)
    if not 7 <= len(digits) <= 15 or (strict and not formatted and len(digits) < 8):
        return None
    region = (region or "").upper()
    cc = ISO_CC.get(region)
    if cc:
        nsn = digits
        trunk = TRUNK.get(region, "" if region in NO_TRUNK else "0")
        if cc == "1" and len(nsn) == 11 and nsn.startswith("1"):
            nsn = nsn[1:]
        elif trunk and nsn.startswith(trunk) and len(nsn) - len(trunk) >= CODES[cc][1]:
            nsn = nsn[len(trunk):]
        return "+" + cc + nsn
    return digits


def info(value):
    """What the number itself tells: calling code, country, national number, possible length, toll-free."""
    v = str(value or "")
    out = {"e164": None, "cc": None, "national": None, "countries": [], "country": None, "possible": None,
           "expected": None, "kind": None}
    if not v.startswith("+"):
        out["national"] = re.sub(r"\D", "", v)
        return out
    digits = v[1:]
    cc, nsn = split_cc(digits)
    out["e164"] = v
    if not cc:
        out["possible"] = False
        return out
    isos, lo, hi, name = CODES[cc]
    out.update(cc=cc, national=nsn, expected=(lo, hi), possible=lo <= len(nsn) <= hi)
    out["countries"] = [i for i in isos.split() if i != "XX"]
    out["country"] = name
    if cc == "1" and len(nsn) == 10:
        area = nsn[:3]
        iso = NANP_AREA.get(area, "US")
        out["countries"], out["country"] = [iso], country_name(iso)
        out["possible"] = nsn[0] in "23456789" and nsn[3] in "23456789"
        if area in NANP_TOLL_FREE:
            out["kind"] = "Toll-free"
        elif area == "900":
            out["kind"] = "Premium rate"
    elif cc == "7" and nsn[:1] in ("6", "7"):
        out["countries"], out["country"] = ["KZ"], "Kazakhstan"
    elif cc == "7":
        out["countries"], out["country"] = ["RU"], "Russia"
    elif cc == "44":
        iso = UK_CROWN.get(nsn[:4], "GB")
        out["countries"], out["country"] = [iso], country_name(iso)
        if nsn.startswith(("800", "808")):
            out["kind"] = "Freephone"
        elif nsn.startswith("9"):
            out["kind"] = "Premium rate"
        elif nsn.startswith("7") and not nsn.startswith(("70", "76")):
            out["kind"] = "Mobile"
    elif isos == "XX":
        out["kind"] = "Non-geographic"
    return out


def pretty(value):
    """'+447700900123' -> '+44 7700900123' (calling code separated)."""
    v = str(value or "")
    if not v.startswith("+"):
        return v
    cc, nsn = split_cc(v[1:])
    return f"+{cc} {nsn}" if cc else v
