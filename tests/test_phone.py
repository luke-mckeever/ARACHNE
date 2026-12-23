"""Phone numbers as an indicator type: detection for any country, normalisation, the offline analysis module.
Run: python -m unittest discover -s tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from osint import entities as E  # noqa: E402
from osint import phone as P  # noqa: E402
from osint import modules  # noqa: E402,F401
from osint.registry import MODULES, Ctx, Entity, NotFound, Result  # noqa: E402


class Detect(unittest.TestCase):
    CASES = {
        "+44 20 7946 0958": "+442079460958",
        "+44 (0)20 7946 0958": "+442079460958",
        "0044 7700 900123": "+447700900123",
        "tel:+1-202-555-0123;ext=5": "+12025550123",
        "+1 202 555 0123 x45": "+12025550123",
        "+91 98765 43210": "+919876543210",
        "+86 138 0013 8000": "+8613800138000",
        "+55 11 91234-5678": "+5511912345678",
        "+234 803 123 4567": "+2348031234567",
        "+7 701 123 4567": "+77011234567",
        "+81-3-1234-5678": "+81312345678",
        "+33 6 12 34 56 78": "+33612345678",
        "+49 (30) 1234567": "+49301234567",
        "+61 4 1234 5678": "+61412345678",
        "+971 50 123 4567": "+971501234567",
        "+1.4135551234": "+14135551234",
        "+44 20 7946 0958": "+442079460958",
    }

    def test_international_any_country(self):
        for raw, want in self.CASES.items():
            self.assertEqual(E.detect(raw), ("phone", want), raw)

    def test_defanged_and_tel_uri(self):
        self.assertEqual(E.detect("tel:+33612345678"), ("phone", "+33612345678"))
        self.assertEqual(E.detect("callto:+44 20 7946 0958"), ("phone", "+442079460958"))

    def test_national_numbers(self):
        self.assertEqual(E.detect("07700 900123"), ("phone", "07700900123"))       # no default country: as typed
        self.assertEqual(E.detect("07700 900123", "GB"), ("phone", "+447700900123"))
        self.assertEqual(E.detect("(202) 555-0123", "US"), ("phone", "+12025550123"))
        self.assertEqual(E.detect("1-202-555-0123", "US"), ("phone", "+12025550123"))
        self.assertEqual(E.detect("030 1234567", "DE"), ("phone", "+49301234567"))
        self.assertEqual(E.detect("06 12 34 56 78", "FR"), ("phone", "+33612345678"))
        self.assertEqual(E.detect("06 1234 5678", "IT"), ("phone", "+390612345678"))   # Italy keeps its 0
        self.assertEqual(E.detect("8 912 345-67-89", "RU"), ("phone", "+79123456789"))
        self.assertEqual(E.detect("+44 20 7946 0958", "US"), ("phone", "+442079460958"))  # own code always wins

    def test_other_types_untouched(self):
        for raw, typ in {"8.8.8.8": "ipv4", "2001:db8::1": "ipv6", "AS15169": "asn", "CVE-2021-44228": "cve",
                         "evil.com": "domain", "torvalds": "username", "123456": "username",
                         "2026-12-23": "username", "a@b.com": "email",
                         "d41d8cd98f00b204e9800998ecf8427e": "hash"}.items():
            self.assertEqual(E.detect(raw)[0], typ, raw)

    def test_not_phones(self):
        for raw in ("+12", "1.2.3.4.5", "+44 20 7946 0958 0000 0000 00", "12+34567890"):
            self.assertNotEqual(E.detect(raw)[0], "phone", raw)

    def test_normalize(self):
        self.assertEqual(E.normalize("phone", "+44 20 7946 0958"), "+442079460958")
        self.assertEqual(E.normalize("phone", "0207 946 0958", "GB"), "+442079460958")
        self.assertIsNone(E.normalize("phone", "hello"))
        self.assertEqual(E.node_id("phone", "+442079460958"), "phone:+442079460958")


class Info(unittest.TestCase):
    def test_countries(self):
        for num, country in {"+442079460958": "United Kingdom", "+14165550123": "Canada", "+12025550123": "United States",
                             "+18765551234": "Jamaica", "+77011234567": "Kazakhstan", "+79123456789": "Russia",
                             "+2348031234567": "Nigeria", "+919876543210": "India", "+441534123456": "Jersey",
                             "+80012345678": "International Freephone"}.items():
            self.assertEqual(P.info(num)["country"], country, num)

    def test_possible_and_kind(self):
        self.assertTrue(P.info("+442079460958")["possible"])
        self.assertFalse(P.info("+4420794")["possible"])
        self.assertEqual(P.info("+18005551234")["kind"], "Toll-free")
        self.assertEqual(P.info("+19005551234")["kind"], "Premium rate")
        self.assertEqual(P.info("+447700900123")["kind"], "Mobile")
        self.assertIsNone(P.info("+99912345678")["cc"])

    def test_every_country_has_a_name_and_code(self):
        rows = P.countries()
        self.assertGreater(len(rows), 220)
        for iso, name, cc in rows:
            self.assertRegex(iso, r"^[A-Z]{2}$")
            self.assertTrue(name and name != iso, iso)
            self.assertIn(cc, P.CODES)


class Modules(unittest.TestCase):
    def run_mod(self, name, value, settings=None):
        mod = MODULES[name]
        r = Result()
        mod.fn(Entity("phone", value), Ctx(settings or {}, mod), r)
        return r

    def test_registered(self):
        for name in ("phone_info", "ipqs_phone", "veriphone"):
            self.assertEqual(MODULES[name].types, ["phone"])

    def test_phone_info_offline(self):
        r = self.run_mod("phone_info", "+442079460958")
        kv = dict(r.summary)
        self.assertEqual(kv["Country"], "United Kingdom")
        self.assertEqual(kv["Calling code"], "+44")
        self.assertEqual(kv["Possible number"], "Yes")
        self.assertTrue(any(lnk["url"] == "https://wa.me/442079460958" for lnk in r.links))

    def test_phone_info_no_country_code(self):
        r = self.run_mod("phone_info", "07700900123")
        self.assertIn("no-country-code", r.tags)

    def test_keyed_sources_need_country_code(self):
        settings = {"api_keys": {"ipqs": "x", "veriphone": "y"}}
        for name in ("ipqs_phone", "veriphone"):
            with self.assertRaises(NotFound):
                self.run_mod(name, "07700900123", settings)

    def test_ipqs_phone_verdict(self):
        mod = MODULES["ipqs_phone"]
        ctx = Ctx({"api_keys": {"ipqs": "KEY"}}, mod)
        seen = {}

        def fake(url, **kw):
            seen["url"], seen["params"] = url, kw.get("params")
            return {"success": True, "valid": True, "fraud_score": 92, "recent_abuse": True, "VOIP": True,
                    "carrier": "Example Telecom", "line_type": "VOIP", "country": "GB", "city": "London"}
        ctx.get_json = fake
        r = Result()
        mod.fn(Entity("phone", "+442079460958"), ctx, r)
        self.assertEqual(seen["url"], "https://ipqualityscore.com/api/json/phone/KEY/442079460958")
        self.assertEqual(seen["params"]["country[]"], "GB")
        self.assertEqual(r.verdict, "malicious")
        self.assertIn("recent-abuse", r.tags)
        self.assertIn("voip", r.tags)

    def test_veriphone_request(self):
        mod = MODULES["veriphone"]
        ctx = Ctx({"api_keys": {"veriphone": "VK"}}, mod)
        seen = {}

        def fake(url, **kw):
            seen.update(url=url, **kw)
            return {"status": "success", "phone_valid": True, "phone_type": "mobile", "carrier": "EE",
                    "country": "United Kingdom", "country_code": "GB", "e164": "+447700900123"}
        ctx.get_json = fake
        r = Result()
        mod.fn(Entity("phone", "+447700900123"), ctx, r)
        self.assertEqual(seen["params"], {"phone": "+447700900123"})
        self.assertEqual(seen["headers"], {"Authorization": "Bearer VK"})
        self.assertEqual(dict(r.summary)["Carrier"], "EE")
        self.assertIn("mobile", r.tags)


if __name__ == "__main__":
    unittest.main()


class FreeSpamSources(unittest.TestCase):
    CSV = ("Company_Phone_Number,Created_Date,Violation_Date,Consumer_City,Consumer_State,Consumer_Area_Code,Subject,"
           "Recorded_Message_Or_Robocall\n"
           "8005551234,2026-12-22 10:00:00,2026-12-22 09:58:00,Austin,Texas,512,Reducing your debt,Y\n"
           "18005551234,2026-12-22 11:00:00,2026-12-22 10:58:00,Miami,Florida,305,Reducing your debt,N\n"
           "2025550123,2026-12-22 12:00:00,2026-12-22 11:58:00,Boise,Idaho,208,Medical & prescriptions,Y\n")

    class Resp:
        def __init__(self, body):
            self.body = body.encode()

    def test_ftc_parse(self):
        from osint.modules.phone import ftc_parse
        d = ftc_parse(self.Resp(self.CSV))
        self.assertEqual(d["8005551234"][0], 2)
        self.assertEqual(d["8005551234"][1], 1)
        self.assertEqual(d["8005551234"][2], {"Reducing your debt": 2})
        self.assertEqual(d["2025550123"][3], {"Idaho": 1})

    def _ftc(self, value, files):
        from osint.modules import phone as PM
        PM._ftc_missing.clear()
        mod = MODULES["ftc_dnc"]
        ctx = Ctx({}, mod)
        days = []

        def feed(url, parse, **kw):
            days.append(url)
            if len(days) in files:
                return parse(self.Resp(self.CSV))
            from osint.util import HttpError
            raise HttpError(404, b"", url)
        ctx.feed = feed
        r = Result()
        mod.fn(Entity("phone", value), ctx, r)
        return r, days

    def test_ftc_reported_number(self):
        r, days = self._ftc("+18005551234", {1, 2, 3})
        self.assertEqual(len(days), 14)
        self.assertTrue(days[0].startswith("https://www.ftc.gov/sites/default/files/DNC_Complaint_Numbers_"))
        kv = dict(r.summary)
        self.assertEqual(kv["Complaints"], 6)
        self.assertEqual(kv["Robocalls"], 3)
        self.assertEqual(r.verdict, "suspicious")
        self.assertIn("robocall", r.tags)

    def test_ftc_not_reported_and_not_us(self):
        r, _ = self._ftc("+12125550199", {1})
        self.assertEqual(dict(r.summary)["Complaints"], 0)
        self.assertIsNone(r.verdict)
        with self.assertRaises(NotFound):
            self._ftc("+442079460958", {1})

    def test_skipcalls(self):
        mod = MODULES["skipcalls"]
        ctx = Ctx({}, mod)
        seen = {}

        def fake(url, **kw):
            seen["url"] = url
            return {"number": "8005551234", "is_spam": True, "status_code": 110, "status_description": "scam"}
        ctx.get_json = fake
        r = Result()
        mod.fn(Entity("phone", "+18005551234"), ctx, r)
        self.assertEqual(seen["url"], "https://spam.skipcalls.com/check/8005551234")
        self.assertEqual(r.verdict, "suspicious")
        self.assertIn("spam", r.tags)
        ctx.get_json = lambda url, **kw: {"number": "2024561111", "is_spam": True, "status_code": 180, "status_description": "other"}
        r = Result()
        mod.fn(Entity("phone", "+12024561111"), ctx, r)
        self.assertIsNone(r.verdict, "listed without a real category: no verdict")
        ctx.get_json = lambda url, **kw: {"number": "3125550000", "is_spam": False}
        r = Result()
        mod.fn(Entity("phone", "+13125550000"), ctx, r)
        self.assertIsNone(r.verdict)
        self.assertEqual(dict(r.summary)["Listed"], False)
