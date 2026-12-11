"""Make a practice organisation: an account list and two weeks of sign-ins, with known attacks planted.

Everything is made up. Addresses come from ranges kept for documentation and testing
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and from 100.64.0.0/10.
"""
import random
from datetime import datetime, timedelta, timezone

from .readers import Account, SignIn

FIRST = ["aisha", "ben", "chloe", "darren", "elena", "farid", "grace", "hui", "isaac", "jia", "kumar", "lina", "marcus", "nadia",
         "omar", "priya", "qing", "rahul", "sara", "tom", "uma", "victor", "wei", "xin", "yusuf", "zara", "amir", "bella", "chen",
         "divya", "ethan", "fiona", "gopal", "hana", "ivan", "jun", "kai", "lucas", "mei", "nora"]
LAST = ["tan", "lim", "lee", "ng", "wong", "goh", "chua", "ong", "koh", "teo", "singh", "kumar", "rahman", "ali", "fernandez",
        "smith", "jones", "patel", "nair", "chen", "yeo", "ho", "low", "toh", "seah"]

# office: (country, city, lat, lon, utc offset)
OFFICES = [("SG", "Singapore", 1.29, 103.85, 8), ("GB", "London", 51.51, -0.13, 0), ("AU", "Sydney", -33.87, 151.21, 11)]
TRIPS = [("JP", "Tokyo", 35.68, 139.69, 9), ("GB", "London", 51.51, -0.13, 0), ("US", "San Francisco", 37.77, -122.42, -8),
         ("AU", "Sydney", -33.87, 151.21, 11), ("IN", "Bengaluru", 12.97, 77.59, 5), ("DE", "Berlin", 52.52, 13.41, 1)]
ATTACKER_PLACES = [("RU", "Moscow", 55.76, 37.62), ("NG", "Lagos", 6.52, 3.38), ("BR", "Sao Paulo", -23.55, -46.63),
                   ("RO", "Bucharest", 44.43, 26.1), ("US", "Ashburn", 39.04, -77.49), ("NL", "Amsterdam", 52.37, 4.9),
                   ("UA", "Kyiv", 50.45, 30.52), ("KR", "Seoul", 37.57, 126.98), ("IR", "Tehran", 35.69, 51.39)]
VPN = ("203.0.113.200", "US", "Ashburn", 39.04, -77.49)
START = datetime(2026, 11, 2, tzinfo=timezone.utc)
DAYS = 14


class Org:
    def __init__(self, seed):
        self.r = random.Random(seed)
        r = self.r
        n = r.randint(30, 110)
        names = set()
        while len(names) < n:
            names.add(f"{r.choice(FIRST)}.{r.choice(LAST)}")
        self.people = sorted(names)
        self.office = {u: OFFICES[0] if r.random() < 0.8 else r.choice(OFFICES[1:]) for u in self.people}
        self.nat = {o[1]: f"203.0.113.{10 + i}" for i, o in enumerate(OFFICES)}
        self.home_ip = {u: self.ip() for u in self.people}
        admins = r.sample(self.people, 3)
        self.accounts = []
        for u in self.people:
            self.accounts.append(Account(user=u, enabled=True, admin=u in admins, mfa=u in admins or r.random() < 0.9,
                                         last_sign_in=START - timedelta(days=r.randint(1, 20), hours=r.randint(0, 23)),
                                         created=START - timedelta(days=r.randint(100, 2000)), kind="person"))
        for svc in ("svc-backup", "svc-crm", "svc-mailer"):
            self.accounts.append(Account(user=svc, enabled=True, admin=False, mfa=False, last_sign_in=START - timedelta(hours=2),
                                         created=START - timedelta(days=900), kind="service"))
        for _ in range(2):   # people who left and were disabled properly
            u = f"{r.choice(FIRST)}.{r.choice(LAST)}.old"
            self.accounts.append(Account(user=u, enabled=False, admin=False, mfa=True, last_sign_in=START - timedelta(days=r.randint(30, 200)),
                                         created=START - timedelta(days=1500), kind="person", end_date=START - timedelta(days=r.randint(30, 200))))
        self.vpn_users = set(r.sample(self.people, max(6, len(self.people) // 8)))
        self.events = []
        self.truth = []
        self.known_ips = [VPN[0]]

    def ip(self):
        return f"100.{self.r.randint(64, 127)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"

    def bad_ip(self):
        return f"{self.r.choice(['192.0.2', '198.51.100'])}.{self.r.randint(1, 254)}"

    def add(self, t, user, ok, ip, place, **kw):
        c, city, lat, lon = place[:4]
        self.events.append(SignIn(time=t, user=user, ok=ok, ip=ip, source=ip, country=c, city=city,
                                  lat=lat + self.r.uniform(-0.05, 0.05), lon=lon + self.r.uniform(-0.05, 0.05), **kw))

    def acct(self, u):
        return next(a for a in self.accounts if a.user == u)

    # ---- a normal fortnight ----
    def normal(self):
        r = self.r
        trips = {}
        for u in r.sample(self.people, max(1, len(self.people) // 20)):
            d0 = r.randint(2, 8)
            trips[u] = (r.choice([t for t in TRIPS if t[1] != self.office[u][1]]), d0, d0 + r.randint(2, 4))
        expiry_day = r.randint(1, DAYS - 2)
        for d in range(DAYS):
            day = START + timedelta(days=d)
            weekend = day.weekday() >= 5
            for u in self.people:
                home = self.office[u]
                place, tz, ip_pool = home, home[4], None
                trip = trips.get(u)
                if trip and d in (trip[1], trip[2] + 1):
                    continue                     # flying there or back
                if trip and trip[1] < d <= trip[2]:
                    dest = trip[0]
                    place, tz = dest, dest[4]
                    ip_pool = [self.ip()]
                if weekend and r.random() < 0.7:
                    continue
                for s in range(r.randint(1, 3)):
                    local = r.uniform(8, 19) if not weekend else r.uniform(10, 22)
                    t = day + timedelta(hours=local - tz)
                    if ip_pool:
                        ip = ip_pool[0]
                    elif u in self.vpn_users and r.random() < 0.3:
                        ip, place2 = VPN[0], (VPN[1], VPN[2], VPN[3], VPN[4])
                        self.add(t, u, True, ip, place2, client="browser", mfa="passed" if r.random() < 0.3 else "", app="Mail")
                        continue
                    elif not weekend and r.random() < 0.6:
                        ip = self.nat[home[1]]
                    elif r.random() < 0.3:
                        ip = self.ip()        # phone on mobile data
                    else:
                        ip = self.home_ip[u]
                    client = "mobile" if r.random() < 0.25 else "browser"
                    if r.random() < 0.03:     # typed the password wrong a few times
                        for k in range(r.randint(1, 4)):
                            self.add(t - timedelta(minutes=5 - k), u, False, ip, place, reason="bad-password", client=client, app="Portal")
                    if r.random() < 0.02:     # turned down a prompt by accident, then approved
                        self.add(t - timedelta(minutes=1), u, False, ip, place, reason="mfa", mfa="denied", client=client, app="Portal")
                    if d == expiry_day and home[1] == "Singapore" and s == 0 and ip == self.nat["Singapore"] and r.random() < 0.4:
                        self.add(t - timedelta(minutes=2), u, False, ip, place, reason="expired", client=client, app="Portal")
                    self.add(t, u, True, ip, place, client=client, mfa="passed" if r.random() < 0.3 else "",
                             app=r.choice(["Mail", "Portal", "Files", "Chat"]))
            for svc in ("svc-backup", "svc-crm", "svc-mailer"):
                for h in range(0, 24, 3):
                    self.events.append(SignIn(time=day + timedelta(hours=h, minutes=r.randint(0, 5)), user=svc, ok=True, ip="10.0.5.20",
                                              source="10.0.5.20", client="service", app="API"))
        return self

    # ---- attacks ----
    def when(self):
        return START + timedelta(days=self.r.randint(3, DAYS - 2), hours=self.r.uniform(0, 23))

    def victims(self, k):
        return self.r.sample(self.people, k)

    def spray(self, success=False, made_up=False, sources=1):
        r = self.r
        t0 = self.when()
        place = r.choice(ATTACKER_PLACES)
        win = None
        for s in range(sources):
            ip = self.bad_ip()
            n = r.randint(8, min(40, len(self.people)))
            targets = [f"{r.choice(FIRST)}.{r.choice(LAST)}x{i}" for i in range(n)] if made_up else self.victims(n)
            t = t0 + timedelta(minutes=s * 7)
            for u in targets:
                for _ in range(r.randint(1, 2)):
                    t += timedelta(seconds=r.uniform(5, 120))
                    self.add(t, u, False, ip, place, reason="no-such-user" if made_up else "bad-password", client="browser", app="Portal")
            self.truth.append(("spray", "", ip))
            if success and s == 0:
                win = r.choice([u for u in self.people if u not in targets] or self.people)
                self.add(t + timedelta(seconds=40), win, True, ip, place, client="browser", app="Mail")
                self.truth.append(("spray-success", win, ip))
        return self

    def brute(self, success=False):
        r = self.r
        u, = self.victims(1)
        ip = self.bad_ip()
        place = r.choice(ATTACKER_PLACES)
        t = self.when()
        for _ in range(r.randint(12, 40)):
            t += timedelta(seconds=r.uniform(2, 30))
            self.add(t, u, False, ip, place, reason="bad-password", client="browser", app="Portal")
        self.truth.append(("brute-force", u, ip))
        if success:
            self.add(t + timedelta(seconds=20), u, True, ip, place, client="browser", app="Mail")
            self.truth.append(("brute-success", u, ip))
        return self

    def takeover(self):
        """Someone else uses a stolen password from far away, shortly after the real person signed in."""
        r = self.r
        real = [e for e in self.events if e.ok and e.user in self.people and e.country == "SG" and e.ip != VPN[0]
                and START + timedelta(days=2) < e.time < START + timedelta(days=DAYS - 1)]
        e = r.choice(real)
        ip, place = self.bad_ip(), r.choice([p for p in ATTACKER_PLACES if p[0] not in ("US",)])
        self.add(e.time + timedelta(minutes=r.randint(20, 240)), e.user, True, ip, place, client="browser", app="Files")
        self.truth.append(("impossible-travel", e.user, ip))
        return self

    def fatigue(self, approved=True):
        r = self.r
        u, = self.victims(1)
        ip, place = self.bad_ip(), r.choice(ATTACKER_PLACES)
        t = self.when()
        for _ in range(r.randint(5, 15)):
            t += timedelta(minutes=r.uniform(0.5, 4))
            self.add(t, u, False, ip, place, reason="mfa", mfa=r.choice(["denied", "no-response"]), client="browser", app="Portal")
        if approved:
            self.add(t + timedelta(minutes=2), u, True, ip, place, mfa="passed", client="browser", app="Mail")
        self.truth.append(("mfa-fatigue", u, ip))
        return self

    def legacy(self):
        r = self.r
        u, = self.victims(1)
        ip, place = self.bad_ip(), r.choice(ATTACKER_PLACES)
        t = self.when()
        for _ in range(r.randint(1, 6)):
            t += timedelta(minutes=r.uniform(1, 60))
            self.add(t, u, True, ip, place, client=r.choice(["legacy-imap", "legacy-pop", "legacy-smtp"]), app="Mail")
        self.truth.append(("legacy-auth", u, ip))
        return self

    def dormant(self):
        r = self.r
        u = f"{r.choice(FIRST)}.{r.choice(LAST)}.project"
        self.accounts.append(Account(user=u, enabled=True, mfa=False, last_sign_in=START - timedelta(days=r.randint(95, 400)),
                                     created=START - timedelta(days=900), kind="person"))
        ip = self.bad_ip()
        self.add(self.when(), u, True, ip, r.choice(ATTACKER_PLACES), client="browser", app="Files")
        self.truth += [("dormant-reuse", u, ip), ("stale-account", u, "")]
        return self

    def leaver_sign_in(self):
        r = self.r
        old = [a for a in self.accounts if a.end_date]
        a = r.choice(old)
        a.enabled = True              # never switched off
        ip = self.ip()
        self.add(self.when(), a.user, True, ip, OFFICES[0], client="browser", app="Files")
        self.truth += [("leaver-sign-in", a.user, ip), ("leaver-enabled", a.user, "")]
        return self

    def admin_no_mfa(self):
        a = self.acct(self.r.choice([p for p in self.people if not self.acct(p).admin]))
        a.admin, a.mfa = True, False
        self.truth.append(("admin-no-mfa", a.user, ""))
        return self

    def leaver_enabled(self):
        r = self.r
        u = f"{r.choice(FIRST)}.{r.choice(LAST)}.left"
        self.accounts.append(Account(user=u, enabled=True, mfa=True, last_sign_in=START - timedelta(days=r.randint(5, 40)),
                                     created=START - timedelta(days=700), kind="person", end_date=START - timedelta(days=r.randint(3, 30))))
        self.truth.append(("leaver-enabled", u, ""))
        return self

    def shared(self):
        u = self.r.choice(["reception", "frontdesk", "training", "shared"])
        self.accounts.append(Account(user=u, enabled=True, mfa=False, last_sign_in=START - timedelta(days=2),
                                     created=START - timedelta(days=500), kind="shared"))
        self.truth.append(("shared-account", u, ""))
        return self

    def service_by_hand(self):
        ip = self.ip()
        u = self.r.choice(["svc-backup", "svc-crm", "svc-mailer"])
        self.add(self.when(), u, True, ip, OFFICES[0], client="browser", app="Portal")
        self.truth.append(("service-interactive", u, ip))
        return self

    def stale_admin(self):
        r = self.r
        u = f"{r.choice(FIRST)}.{r.choice(LAST)}.admin"
        self.accounts.append(Account(user=u, enabled=True, admin=True, mfa=True, last_sign_in=START - timedelta(days=r.randint(100, 500)),
                                     created=START - timedelta(days=1000), kind="person"))
        self.truth.append(("stale-account", u, "", "medium"))
        return self

    def done(self):
        self.events.sort(key=lambda e: e.time)
        return self


ATTACKS = {
    "spray": lambda o: o.spray(),
    "spray-success": lambda o: o.spray(success=True),
    "spray-many-sources": lambda o: o.spray(sources=3),
    "made-up-names": lambda o: o.spray(made_up=True),
    "brute-force": lambda o: o.brute(),
    "brute-success": lambda o: o.brute(success=True),
    "stolen-password-abroad": lambda o: o.takeover(),
    "mfa-fatigue-approved": lambda o: o.fatigue(True),
    "mfa-fatigue-refused": lambda o: o.fatigue(False),
    "legacy-protocol": lambda o: o.legacy(),
    "dormant-account": lambda o: o.dormant(),
    "leaver-signs-in": lambda o: o.leaver_sign_in(),
    "admin-without-mfa": lambda o: o.admin_no_mfa(),
    "leaver-still-enabled": lambda o: o.leaver_enabled(),
    "shared-account": lambda o: o.shared(),
    "service-used-by-hand": lambda o: o.service_by_hand(),
    "stale-admin": lambda o: o.stale_admin(),
}
# the alert that proves each attack was caught, and the lowest severity that counts
EXPECT = {"spray": ("spray", "medium"), "spray-success": ("spray-success", "high"), "brute-force": ("brute-force", "medium"),
          "brute-success": ("brute-success", "high"), "impossible-travel": ("impossible-travel", "medium"),
          "mfa-fatigue": ("mfa-fatigue", "medium"), "legacy-auth": ("legacy-auth", "medium"), "dormant-reuse": ("dormant-reuse", "medium"),
          "stale-account": ("stale-account", "low"), "leaver-sign-in": ("leaver-sign-in", "high"), "leaver-enabled": ("leaver-enabled", "high"),
          "admin-no-mfa": ("admin-no-mfa", "high"), "shared-account": ("shared-account", "medium"),
          "service-interactive": ("service-interactive", "medium")}


def make(seed, attack=None):
    o = Org(seed).normal()
    if attack:
        ATTACKS[attack](o)
    return o.done()
