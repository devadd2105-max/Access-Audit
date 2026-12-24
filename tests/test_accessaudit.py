import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from accessaudit import detect, evaluate, readers, report, simulate
from accessaudit.__main__ import main
from accessaudit.readers import Account, SignIn

T0 = datetime(2026, 11, 2, 1, 0, tzinfo=timezone.utc)


def si(minutes, user, ok, ip="198.51.100.9", **kw):
    return SignIn(time=T0 + timedelta(minutes=minutes), user=user, ok=ok, ip=ip, source=ip, **kw)


def rules(fs, sev=("high", "medium")):
    return sorted({f.rule for f in fs if f.severity in sev})


class Checks(unittest.TestCase):
    def test_spray_and_success(self):
        ev = [si(i, f"user{i}", False, reason="bad-password") for i in range(8)] + [si(20, "victim", True)]
        fs = detect.run(ev)
        self.assertEqual(rules(fs), ["spray", "spray-success"])

    def test_accounts_attacked_one_at_a_time_are_a_spray(self):
        for tries in (4, 9):
            ev = [si(a * 20 + k, f"user{a}", False, reason="bad-password") for a in range(30) for k in range(tries)]
            self.assertEqual(rules(detect.run(ev)), ["spray"], tries)
        slow = [si(a * 60 + k * 5, f"user{a}", False, reason="bad-password") for a in range(8) for k in range(12)]
        self.assertEqual(rules(detect.run(sorted(slow, key=lambda e: e.time))), [])  # one account an hour: too few in 2 hours
        side = [si(k * 5 + a, f"user{a}", False, reason="bad-password") for k in range(12) for a in range(8)]
        self.assertEqual(rules(detect.run(side)), ["spray"])                          # 12 slow tries each, side by side

    def test_one_guessed_account_and_a_few_typos_are_not_a_spray(self):
        ev = [si(i, "amy", False, reason="bad-password") for i in range(30)]
        ev += [si(40 + i, f"user{i}", False, reason="bad-password") for i in range(3)]
        self.assertEqual(rules(detect.run(ev)), ["brute-force"])

    def test_own_typos_are_not_a_spray(self):
        ev = []
        for i in range(20):
            ev += [si(i, f"user{i}", False, ip="203.0.113.10", reason="expired"), si(i + 1, f"user{i}", True, ip="203.0.113.10")]
        self.assertEqual(rules(detect.run(sorted(ev, key=lambda e: e.time))), [])

    def test_brute_force(self):
        ev = [si(i, "amy", False, reason="bad-password") for i in range(12)]
        self.assertEqual(rules(detect.run(ev)), ["brute-force"])
        self.assertEqual(rules(detect.run(ev + [si(13, "amy", True)])), ["brute-force", "brute-success"])

    def test_impossible_travel_and_real_flight(self):
        sg = dict(country="SG", lat=1.29, lon=103.85)
        ev = [si(0, "bo", True, ip="100.64.0.1", **sg), si(60, "bo", True, ip="192.0.2.5", country="RU", lat=55.7, lon=37.6)]
        self.assertEqual(rules(detect.run(ev)), ["impossible-travel"])
        ev = [si(0, "bo", True, ip="100.64.0.1", **sg), si(60 * 9, "bo", True, ip="100.64.0.2", country="JP", lat=35.7, lon=139.7)]
        self.assertEqual(rules(detect.run(ev)), [])

    def test_listed_vpn_is_not_travel(self):
        ev = [si(0, "bo", True, ip="100.64.0.1", country="SG", lat=1.29, lon=103.85),
              si(10, "bo", True, ip="203.0.113.200", country="US", lat=39.0, lon=-77.5)]
        self.assertEqual(rules(detect.run(ev)), ["impossible-travel"])
        self.assertEqual(rules(detect.run(ev, known_ips=["203.0.113.0/24"])), [])

    def test_mfa_fatigue(self):
        ev = [si(i, "cy", False, reason="mfa", mfa="denied") for i in range(5)]
        fs = detect.run(ev)
        self.assertEqual([(f.rule, f.severity) for f in fs], [("mfa-fatigue", "medium")])
        fs = detect.run(ev + [si(7, "cy", True, mfa="passed")])
        self.assertIn(("mfa-fatigue", "high"), [(f.rule, f.severity) for f in fs])

    def test_accounts(self):
        old = T0 - timedelta(days=200)
        acc = [Account("boss", admin=True, mfa=False, last_sign_in=T0), Account("gone", end_date=T0 - timedelta(days=5), last_sign_in=old),
               Account("reception", kind="shared", mfa=True, last_sign_in=T0), Account("ok.person", mfa=True, last_sign_in=T0),
               Account("old.admin", admin=True, mfa=True, last_sign_in=old)]
        fs = detect.run([], acc, as_of=T0)
        got = {(f.rule, f.user, f.severity) for f in fs}
        self.assertIn(("admin-no-mfa", "boss", "high"), got)
        self.assertIn(("leaver-enabled", "gone", "high"), got)
        self.assertIn(("shared-account", "reception", "medium"), got)
        self.assertIn(("stale-account", "old.admin", "medium"), got)
        self.assertFalse([f for f in fs if f.user == "ok.person"])

    def test_disabled_account_sign_in(self):
        acc = [Account("ex", enabled=False, mfa=True, last_sign_in=T0 - timedelta(days=1))]
        self.assertIn("leaver-sign-in", rules(detect.run([si(0, "ex", True)], acc)))


class Readers(unittest.TestCase):
    def test_csv_round_trip_gives_same_findings(self):
        org = simulate.make(3, "brute-success")
        with tempfile.TemporaryDirectory() as d:
            readers.write_signins_csv(org.events, f"{d}/s.csv")
            readers.write_accounts_csv(org.accounts, f"{d}/a.csv")
            ev, skipped = readers.read_signins(f"{d}/s.csv")
            acc = readers.read_accounts(f"{d}/a.csv")
        self.assertEqual(skipped, 0)
        a = [(f.rule, f.user, f.severity) for f in detect.run(org.events, org.accounts, org.known_ips)]
        b = [(f.rule, f.user, f.severity) for f in detect.run(ev, acc, org.known_ips)]
        self.assertEqual(a, b)

    def test_entra_style_columns(self):
        row = {"createdDateTime": "2026-11-02T01:00:00Z", "userPrincipalName": "Amy@Example.org", "ipAddress": "192.0.2.1",
               "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
               "location": {"countryOrRegion": "SG", "geoCoordinates": {"latitude": 1.3, "longitude": 103.8}}, "clientAppUsed": "IMAP4"}
        e = readers.from_row(row)
        self.assertEqual((e.user, e.ok, e.reason, e.client, e.country), ("amy@example.org", False, "bad-password", "legacy-imap", "SG"))

    def test_windows_events_drop_ntlm_twin(self):
        lines = [{"EventID": 4625, "@timestamp": "2020-10-22T08:29:55.210Z", "TargetUserName": f"u{i}", "IpAddress": "-",
                  "WorkstationName": "WS5", "Status": "0xc000006d", "SubStatus": "0xc000006a", "LogonType": "2"} for i in range(6)]
        lines += [{"EventID": 4776, "@timestamp": "2020-10-22T08:29:55.357Z", "TargetUserName": f"u{i}", "Workstation": "WS5",
                   "Status": "0xc000006a"} for i in range(6)]
        lines += [{"EventID": 4624, "@timestamp": "2020-10-22T08:29:56Z", "TargetUserName": "PC1$", "LogonType": "3"}]
        with tempfile.TemporaryDirectory() as d:
            with open(f"{d}/w.json", "w") as fh:
                fh.write("\n".join(json.dumps(x) for x in lines))
            ev, _ = readers.read_signins(f"{d}/w.json")
        self.assertEqual(len(ev), 6)
        self.assertEqual(rules(detect.run(ev)), ["spray"])


class Whole(unittest.TestCase):
    def test_practice_scores(self):
        r = evaluate.run({"attack": range(1, 3), "normal": range(1, 6)})
        self.assertEqual(r["normal_with_medium_or_high"], "0/5")
        self.assertEqual(r["caught"], f"{r['attack_fortnights']}/{r['attack_fortnights']}")

    def test_cli_and_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["simulate", d, "--seed", "4", "--attack", "mfa-fatigue-approved"]), 0)
            out = f"{d}/out.jsonl"
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = main(["check", "--signins", f"{d}/signins.csv", "--accounts", f"{d}/accounts.csv",
                             "--known-ips", f"{d}/known-ips.txt", "--format", "alerts", "--fail-on", "high"])
            self.assertEqual(code, 1)
            alerts = [json.loads(x) for x in buf.getvalue().splitlines()]
            self.assertTrue(all(a["schema"] == "defence-alert/1" and a["layer"] == "identity" for a in alerts))
            self.assertIn("T1621", {a["technique"] for a in alerts})


if __name__ == "__main__":
    unittest.main()
