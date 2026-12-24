"""Read sign-in logs and account lists into one simple shape.

Sign-ins can come from:
  * a CSV or JSON-lines export with the columns below (common Entra ID and Okta
    column names are mapped too, see ALIASES)
  * Windows Security events as JSON lines (Winlogbeat or OTRF Security-Datasets
    style): 4624 success, 4625 failure, 4771 Kerberos pre-auth failure, 4776 NTLM check

Accounts come from a CSV: user, enabled, admin, mfa, last_sign_in, created, kind, end_date.
"""
import csv
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class SignIn:
    time: datetime
    user: str
    ok: bool
    ip: str = ""
    source: str = ""          # where the attempt came from: the IP, or a workstation name when there is no IP
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    reason: str = ""          # bad-password | no-such-user | locked | disabled | expired | mfa | other
    app: str = ""
    client: str = ""          # browser | mobile | service | legacy-imap | legacy-pop | legacy-smtp | legacy-basic | windows
    mfa: str = ""             # "" (not asked) | passed | denied | no-response
    host: str = ""            # machine that logged it


@dataclass
class Account:
    user: str
    enabled: bool = True
    admin: bool = False
    mfa: bool = False
    last_sign_in: datetime | None = None
    created: datetime | None = None
    kind: str = "person"      # person | service | shared
    end_date: datetime | None = None
    extra: dict = field(default_factory=dict)


ALIASES = {
    "time": ["time", "timestamp", "createddatetime", "date (utc)", "date", "published", "@timestamp", "eventtime"],
    "user": ["user", "username", "userprincipalname", "user principal name", "actor.alternateid", "targetusername", "upn"],
    "ip": ["ip", "ipaddress", "ip address", "client.ipaddress", "src_ip", "source ip"],
    "country": ["country", "location.countryorregion", "client.geographicalcontext.country", "country/region"],
    "city": ["city", "location.city", "client.geographicalcontext.city"],
    "lat": ["lat", "latitude", "location.geocoordinates.latitude", "client.geographicalcontext.geolocation.lat"],
    "lon": ["lon", "lng", "longitude", "location.geocoordinates.longitude", "client.geographicalcontext.geolocation.lon"],
    "result": ["result", "status", "outcome.result", "status.errorcode", "outcome"],
    "reason": ["reason", "failurereason", "failure reason", "status.failurereason", "outcome.reason", "sign-in error code"],
    "app": ["app", "appdisplayname", "application", "target"],
    "client": ["client", "clientappused", "client app", "client.useragent.rawuseragent", "protocol"],
    "mfa": ["mfa", "mfa result", "mfadetail", "authenticationrequirement", "mfa_result"],
    "source": ["source", "workstation", "workstationname"],
}

OK_WORDS = {"success", "succeeded", "ok", "true", "0", "allow", "allowed", "passed", "1"}
FAIL_WORDS = {"failure", "failed", "fail", "false", "deny", "denied", "interrupted", "error"}
LEGACY = {"imap": "legacy-imap", "imap4": "legacy-imap", "pop": "legacy-pop", "pop3": "legacy-pop", "smtp": "legacy-smtp",
          "authenticated smtp": "legacy-smtp", "exchange activesync": "legacy-basic", "other clients": "legacy-basic",
          "exchange web services": "legacy-basic", "autodiscover": "legacy-basic", "mapi over http": "legacy-basic",
          "basic": "legacy-basic", "legacy": "legacy-basic"}


def parse_time(v):
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d"):
            try:
                t = datetime.strptime(str(v).strip(), fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _flat(d, prefix=""):
    out = {}
    for k, v in d.items():
        key = f"{prefix}{k}".lower()
        if isinstance(v, dict):
            out.update(_flat(v, key + "."))
        else:
            out[key] = v
    return out


def _pick(row, name):
    for a in ALIASES[name]:
        if a in row and row[a] not in (None, ""):
            return row[a]
    return ""


def _result(v):
    s = str(v).strip().lower()
    if s in OK_WORDS:
        return True
    if s in FAIL_WORDS:
        return False
    if s.isdigit():          # Entra error code: 0 is success
        return s == "0"
    return None


def _reason(v):
    s = str(v).strip().lower()
    if not s:
        return ""
    if any(w in s for w in ("no such user", "no-such-user", "user not found", "does not exist", "50034", "unknown user", "0xc0000064")):
        return "no-such-user"
    if any(w in s for w in ("locked", "50053", "0xc0000234")):
        return "locked"
    if any(w in s for w in ("disabled", "50057", "0xc0000072")):
        return "disabled"
    if any(w in s for w in ("expired", "50055", "0xc0000193", "0xc0000071")):
        return "expired"
    if any(w in s for w in ("mfa", "multi-factor", "50074", "50076", "500121", "verify")):
        return "mfa"
    if any(w in s for w in ("password", "credential", "50126", "0xc000006a", "0xc000006d", "0x18")):
        return "bad-password"
    return s.replace(" ", "-")[:40] if s not in ("-", "none", "null") else ""


def _client(v):
    s = str(v).strip().lower()
    if not s:
        return ""
    for k, c in LEGACY.items():
        if k == s or s.startswith(k):
            return c
    if "browser" in s:
        return "browser"
    if "mobile" in s or "android" in s or "ios" in s:
        return "mobile"
    if s in ("service", "non-interactive", "noninteractive", "daemon"):
        return "service"
    return s.replace(" ", "-")[:30]


def _mfa(v):
    s = str(v).strip().lower()
    if not s or s in ("none", "singlefactorauthentication", "-", "not required"):
        return ""
    if any(w in s for w in ("denied", "deny", "rejected", "fraud")):
        return "denied"
    if any(w in s for w in ("no response", "no-response", "timeout", "timed out", "not answered")):
        return "no-response"
    if any(w in s for w in ("pass", "success", "approved", "multifactorauthentication", "satisfied")):
        return "passed"
    return ""


def from_row(raw):
    row = _flat(raw)
    t = parse_time(_pick(row, "time"))
    user = str(_pick(row, "user")).strip().lower()
    res = _result(_pick(row, "result"))
    if t is None or not user or res is None:
        return None
    ip = str(_pick(row, "ip")).strip()
    ip = "" if ip in ("-", "::1", "127.0.0.1") else ip
    src = ip or str(_pick(row, "source")).strip()
    mfa = _mfa(_pick(row, "mfa"))
    reason = _reason(_pick(row, "reason"))
    if not res and reason == "" and mfa in ("denied", "no-response"):
        reason = "mfa"
    c = str(_pick(row, "country")).strip()
    return SignIn(time=t, user=user, ok=res, ip=ip, source=src, country=c.upper() if len(c) == 2 else c,
                  city=str(_pick(row, "city")).strip(), lat=_num(_pick(row, "lat")), lon=_num(_pick(row, "lon")),
                  reason=reason, app=str(_pick(row, "app")).strip(), client=_client(_pick(row, "client")), mfa=mfa)


WIN_OK = {4624}
WIN_FAIL = {4625, 4771}


def from_windows(e):
    """One Windows Security event (flat keys) to a SignIn, or None if it is not a sign-in we use."""
    eid = e.get("EventID") or e.get("event_id") or (e.get("winlog") or {}).get("event_id")
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        return None
    data = dict(e.get("event_data") or (e.get("winlog") or {}).get("event_data") or {})
    data.update({k: v for k, v in e.items() if not isinstance(v, dict)})
    user = str(data.get("TargetUserName") or "").strip().lower()
    if not user or user in ("-", "anonymous logon") or user.endswith("$"):
        return None
    t = parse_time(data.get("@timestamp") or data.get("TimeCreated") or data.get("EventTime"))
    if t is None:
        return None
    ip = str(data.get("IpAddress") or "").strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    ip = "" if ip in ("-", "::1", "127.0.0.1") else ip
    ws = str(data.get("WorkstationName") or data.get("Workstation") or "").strip()
    src = ip or ("" if ws in ("-", "") else ws.upper())
    host = str(data.get("Hostname") or data.get("Computer") or "")
    if eid in WIN_OK:
        if str(data.get("LogonType")) in ("5", "0"):      # services and the system itself
            return None
        return SignIn(time=t, user=user, ok=True, ip=ip, source=src, client="windows", host=host)
    if eid in WIN_FAIL:
        code = str(data.get("SubStatus") or "").lower()
        if code in ("", "0x0"):
            code = str(data.get("Status") or "").lower()
        if eid == 4771:
            code = {"0x18": "0xc000006a", "0x6": "0xc0000064", "0x12": "0xc0000072"}.get(code, code)
        return SignIn(time=t, user=user, ok=False, ip=ip, source=src, reason=_reason(code) or "other", client="windows", host=host)
    if eid == 4776:
        st = str(data.get("Status") or "").lower()
        if st in ("0x0", "0"):
            return None   # the 4624 that follows carries the success
        return SignIn(time=t, user=user, ok=False, ip="", source=src, reason=_reason(st) or "other", client="windows-ntlm", host=host)
    return None


def _drop_ntlm_twins(events):
    """A failed NTLM sign-in logs a 4625 on the workstation and a 4776 on the domain controller. Keep one."""
    fails = {(e.user, e.source, int(e.time.timestamp())) for e in events if not e.ok and e.client == "windows"}
    out = []
    for e in events:
        if e.client == "windows-ntlm":
            s = int(e.time.timestamp())
            if any((e.user, e.source, s + d) in fails for d in (-2, -1, 0, 1, 2)):
                continue
            e.client = "windows"
        out.append(e)
    return out


def _lines(path):
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                with z.open(name) as fh:
                    for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                        yield line
    else:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh


def read_signins(path):
    """Read a sign-in file. Returns (events sorted by time, lines skipped)."""
    events, skipped = [], 0
    first = next(iter(_lines(path)), "").lstrip("﻿").strip()
    if first.startswith("{") or first.startswith("["):
        windows = False
        text_lines = _lines(path)
        if first.startswith("["):
            try:
                whole = json.loads("".join(_lines(path)))
                if isinstance(whole, list):
                    text_lines = [json.dumps(x) for x in whole]
            except (ValueError, RecursionError):
                pass          # not one JSON array: read it line by line
        for line in text_lines:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except (ValueError, RecursionError):
                skipped += 1
                continue
            if not isinstance(raw, dict):
                skipped += 1
                continue
            if "EventID" in raw or "winlog" in raw or "event_id" in raw:
                windows = True
                e = from_windows(raw)
                if e is None:
                    continue
            else:
                e = from_row(raw)
            if e is None:
                skipped += 1
            else:
                events.append(e)
        if windows:
            events = _drop_ntlm_twins(events)
    else:
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            rows = csv.DictReader(fh)
            while True:
                try:
                    raw = next(rows)
                except StopIteration:
                    break
                except csv.Error:
                    skipped += 1
                    continue
                e = from_row({k.strip(): v for k, v in raw.items() if k is not None and isinstance(v, (str, type(None)))})
                if e is None:
                    skipped += 1
                else:
                    events.append(e)
    events.sort(key=lambda e: e.time)
    return events, skipped


ACC_ALIASES = {
    "user": ["user", "username", "userprincipalname", "upn", "samaccountname", "login", "email"],
    "enabled": ["enabled", "accountenabled", "active", "status"],
    "admin": ["admin", "isadmin", "is_admin", "privileged", "roles", "admin_roles"],
    "mfa": ["mfa", "mfa_enabled", "ismfaregistered", "mfaregistered", "mfa registered", "2fa"],
    "last_sign_in": ["last_sign_in", "lastsignin", "lastsignindatetime", "last_login", "lastlogon", "lastlogondate", "last activity"],
    "created": ["created", "createddatetime", "whencreated", "created_at"],
    "kind": ["kind", "type", "account_type", "usertype"],
    "end_date": ["end_date", "employeeleavedatetime", "leave_date", "termination_date", "last_day"],
}


def _bool(v):
    s = str(v).strip().lower()
    if s in ("", "-", "none"):
        return False
    if s in ("true", "yes", "y", "1", "enabled", "active", "registered"):
        return True
    if s in ("false", "no", "n", "0", "disabled", "inactive", "suspended", "deprovisioned", "not registered"):
        return False
    return bool(s)       # a non-empty list of roles counts as admin


def read_accounts(path):
    out = []
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        rows = csv.DictReader(fh)
        while True:
            try:
                raw = next(rows)
            except StopIteration:
                break
            except csv.Error:
                continue
            row = {k.strip().lower(): (v or "").strip() for k, v in raw.items() if k is not None and isinstance(v, (str, type(None)))}

            def get(name):
                for a in ACC_ALIASES[name]:
                    if row.get(a, "") != "":
                        return row[a]
                return ""
            user = get("user").lower()
            if not user:
                continue
            kind = get("kind").lower() or "person"
            kind = {"member": "person", "user": "person", "human": "person", "serviceaccount": "service", "service account": "service",
                    "generic": "shared", "guest": "person"}.get(kind, kind)
            en = get("enabled")
            out.append(Account(user=user, enabled=_bool(en) if en != "" else True, admin=_bool(get("admin")), mfa=_bool(get("mfa")),
                               last_sign_in=parse_time(get("last_sign_in")), created=parse_time(get("created")), kind=kind,
                               end_date=parse_time(get("end_date"))))
    return out


def write_signins_csv(events, path):
    cols = ["time", "user", "result", "ip", "source", "country", "city", "lat", "lon", "reason", "app", "client", "mfa"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for e in events:
            w.writerow([e.time.isoformat(), e.user, "success" if e.ok else "failure", e.ip, e.source if e.source != e.ip else "",
                        e.country, e.city, "" if e.lat is None else round(e.lat, 4), "" if e.lon is None else round(e.lon, 4),
                        e.reason, e.app, e.client, e.mfa])


def write_accounts_csv(accounts, path):
    cols = ["user", "enabled", "admin", "mfa", "last_sign_in", "created", "kind", "end_date"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for a in accounts:
            iso = lambda t: t.isoformat() if t else ""
            w.writerow([a.user, str(a.enabled).lower(), str(a.admin).lower(), str(a.mfa).lower(), iso(a.last_sign_in), iso(a.created), a.kind, iso(a.end_date)])
