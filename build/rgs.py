#!/usr/bin/env python3
"""Renpho -> Garmin Connect weight sync.

Reads body-scale readings from Renpho's cloud and uploads new ones to Garmin
Connect as weigh-ins with body composition.

Renpho is reached through the same encrypted API its mobile app uses.
Garmin login and upload use the python-garminconnect library.

Commands:
  loop          sync now, then every SYNC_INTERVAL_MINUTES (default)
  sync          sync once and exit
  dry-run       list new readings and what would be uploaded; upload nothing
  auth-garmin   log in to Garmin (asks for the MFA code if your account uses it)
  mfa <code>    finish a Garmin login that is waiting for an MFA code
  auth-renpho   test the Renpho login and list family profiles
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import logging
import os
import random
import re
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

log = logging.getLogger("rgs")

# ---------------------------------------------------------------- settings --

CRED_FILE = Path(os.environ.get("RGS_CREDENTIALS_FILE", "/run/secrets/rgs_credentials"))
DATA_DIR = Path(os.environ.get("RGS_DATA_DIR", "/data"))
TOKEN_DIR = DATA_DIR / "garmin"                      # garmin_tokens.json lives here
MFA_STATE = DATA_DIR / "garmin_mfa_pending.json"     # short-lived, deleted after use
SYNCED_CSV = DATA_DIR / "measurements.csv"           # IDs already handled
UPLOADS_CSV = DATA_DIR / "uploads.csv"               # what was sent to Garmin

MFA_STATE_MAX_AGE_S = 30 * 60

# ------------------------------------------------------------- utilities ---


class UserError(Exception):
    """A problem the user can fix; printed without a traceback."""


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in ("1", "true", "yes", "on")


def num(value: Any) -> float | None:
    """Renpho sends numbers as numbers or strings, sometimes empty."""
    if value is None or isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if f == f else None  # drop NaN


def write_private(path: Path, text: str) -> None:
    """Write a file readable only by this user, replacing it atomically."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def read_credentials(path: Path = CRED_FILE) -> dict[str, str]:
    """Parse KEY=value lines. Read as plain text, never executed.

    Same rules as a Docker .env file: '#' comments, spaces around the value
    trimmed, one pair of surrounding double quotes removed (and everything
    inside them kept exactly), last occurrence wins.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise UserError(f"credentials file not found at {path}. See README.md.") from None
    except PermissionError:
        raise UserError(
            f"credentials file {path} is not readable by uid {os.getuid()}. "
            "On Unraid: chown 99:100 credentials.env && chmod 600 credentials.env"
        ) from None
    creds: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        creds[key.strip()] = value
    return creds


def need(creds: dict[str, str], key: str) -> str:
    value = creds.get(key, "")
    if not value:
        raise UserError(f"{key} is not set in the credentials file")
    return value


# ----------------------------------------------------------------- Renpho --

RENPHO_BASE = "https://cloud.renpho.com"
RENPHO_KEY = b"ed*wijdi$h6fe3ew"     # the Renpho app's own key, public in its code
RENPHO_APP_VERSION = "6.6.0-GarminSync"
RENPHO_PLATFORM = "android-GarminSync"
RENPHO_OK = 101
# Body-scale device codes sent at login.
SCALE_DEVICE_TYPES = ["00002", "00003", "00007", "00008", "00009",
                      "00016", "00026", "00034", "00038", "00051"]


def aes_encrypt(data: bytes, key: bytes = RENPHO_KEY) -> str:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return base64.b64encode(enc.update(padded) + enc.finalize()).decode("ascii")


def aes_decrypt(b64: str, key: bytes = RENPHO_KEY) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = dec.update(base64.b64decode(b64)) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def compact_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class RenphoError(Exception):
    pass


class RenphoAuthError(RenphoError):
    pass


class Renpho:
    def __init__(self, email: str, password: str, session: requests.Session | None = None):
        self.email = email
        self.password = password
        self.s = session or requests.Session()
        # Client headers known to work with this API.
        self.s.headers.update({
            "User-Agent": "RestSharp/112.0.0.0",
            "Accept": "application/json, text/json, text/x-json, text/javascript, application/xml, text/xml",
        })
        self.token: str | None = None
        self.user_id: int | None = None
        self.user: dict[str, Any] = {}
        self.profile: dict[str, Any] = {}   # the account or family member being synced

    # -- transport --

    def _post(self, path: str, payload: bytes, *, auth: bool = True, platform: bool = True) -> Any:
        headers = {"Content-Type": "application/json", "appVersion": RENPHO_APP_VERSION}
        if platform:
            headers["platform"] = RENPHO_PLATFORM
        if auth:
            headers["token"] = self.token or ""
            headers["userId"] = str(self.user_id or "")
        body = compact_json({"encryptData": aes_encrypt(payload)})
        try:
            r = self.s.post(f"{RENPHO_BASE}/{path}", data=body, headers=headers, timeout=30)
        except requests.RequestException as e:
            raise RenphoError(f"could not reach Renpho ({type(e).__name__})") from None
        if r.status_code in (401, 403):
            raise RenphoAuthError(f"Renpho refused the request (HTTP {r.status_code})")
        try:
            reply = r.json()
        except ValueError:
            raise RenphoError(f"Renpho sent a non-JSON reply (HTTP {r.status_code})") from None
        code = reply.get("code")
        try:
            code = int(code)
        except (TypeError, ValueError):
            pass
        if code != RENPHO_OK:
            msg = reply.get("msg") or "no message"
            if code in (401, 403):
                raise RenphoAuthError(f"Renpho: {msg} (code {code})")
            raise RenphoError(f"Renpho: {msg} (code {code})")
        data = reply.get("data")
        if data is None or data == "":
            return None
        if isinstance(data, str):
            try:
                return json.loads(aes_decrypt(data).decode("utf-8-sig"))
            except Exception:
                raise RenphoError("could not decrypt Renpho's reply") from None
        return data  # already plain JSON

    def _call(self, path: str, payload: bytes) -> Any:
        """Authenticated call; logs in first, and once more if the session expired."""
        if not self.token:
            self.login()
        try:
            return self._post(path, payload)
        except RenphoAuthError:
            log.info("Renpho session expired, logging in again")
            self.login()
            return self._post(path, payload)

    # -- API --

    def login(self) -> dict[str, Any]:
        payload = {
            "questionnaire": {},
            "login": {
                "password": self.password,
                "areaCode": "US",
                "appRevision": RENPHO_APP_VERSION,
                "cellphoneType": "GarminRenphoSync",
                "systemType": "11",
                "email": self.email,
                "platform": RENPHO_PLATFORM,
            },
            "bindingList": {"deviceTypes": SCALE_DEVICE_TYPES},
        }
        try:
            reply = self._post("renpho-aggregation/user/login", compact_json(payload), auth=False)
        except RenphoAuthError as e:
            raise RenphoError(f"Renpho login failed: {e}") from None
        login = (reply or {}).get("login") or {}
        token, uid = login.get("token"), login.get("id")
        if not token or uid in (None, ""):
            raise RenphoError("Renpho login reply has no token or user id")
        self.token, self.user_id, self.user = str(token), int(uid), login
        # The app checks the token right after login; failures here aren't fatal.
        try:
            self._post("RenphoHealth/app/sync/getTokenTime", b"{}", platform=False)
        except RenphoError as e:
            log.debug("getTokenTime failed (ignored): %s", e)
        return login

    def family_members(self) -> list[dict[str, Any]]:
        return self._call("RenphoHealth/centerUser/queryFamilyMemberList", b"{}") or []

    def scale_tables(self) -> list[dict[str, Any]]:
        info = self._call("renpho-aggregation/device/count", b"") or {}
        return info.get("scale") or []

    def readings(self, user_id: int, count: int, table: str) -> list[dict[str, Any]]:
        page_size, out, seen = 50, [], set()
        max_pages = count // page_size + 3
        for page in range(1, max_pages + 1):
            payload = compact_json({"pageNum": page, "pageSize": page_size,
                                    "userIds": [str(user_id)], "tableName": table})
            chunk = self._call("RenphoHealth/scale/queryAllMeasureDataList", payload) or []
            new = [m for m in chunk if isinstance(m, dict) and m.get("id") not in seen]
            if not new:
                break
            seen.update(m.get("id") for m in new)
            out.extend(new)
            if len(out) >= count:
                break
        return out

    def resolve_user(self, profile: str) -> int:
        """User id of the logged-in account, or of a family profile by name."""
        if not self.token:
            self.login()
        if not profile or profile == self.user.get("accountName"):
            self.profile = self.user
            return int(self.user_id)
        for member in self.family_members():
            if member.get("accountName") == profile:
                self.profile = member
                return int(member["id"])
        raise UserError(f"no Renpho family profile named {profile!r} (run auth-renpho to list them)")


# --------------------------------------------------- reading -> weigh-in ---

LB_KG = 0.45359237
ST_KG = 6.35029318
UNIT_FACTORS = {"kg": 1.0, "lb": LB_KG, "st": ST_KG}
RENPHO_UNIT_CODES = {1: "kg", 2: "lb", 3: "st", 4: "st"}


@dataclass
class WeighIn:
    measurement_id: int
    when: datetime                 # aware, UTC
    local_label: str               # Renpho's local time string, for display
    kg: float
    unit_note: str                 # how the unit was determined
    percent_fat: float | None = None
    percent_hydration: float | None = None
    muscle_kg: float | None = None
    bone_kg: float | None = None
    basal_met: float | None = None
    metabolic_age: int | None = None
    visceral_fat_rating: int | None = None
    bmi: float | None = None


def reading_time(m: dict[str, Any]) -> datetime | None:
    ts = num(m.get("timeStamp"))
    if not ts or ts <= 0:
        return None
    if ts > 1e11:                  # milliseconds
        ts /= 1000.0
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def detect_unit(m: dict[str, Any], weight: float,
                profile: dict[str, Any] | None = None) -> tuple[str, str]:
    """Work out what unit Renpho's 'weight' number is in.

    Renpho also reports BMI, which is kg / m^2. If height is known, the unit
    whose interpretation reproduces Renpho's own BMI is the right one. Only
    if that's not possible fall back to the weightUnit field.
    """
    bmi, height, height_unit = num(m.get("bmi")), num(m.get("height")), m.get("heightUnit")
    if not height and profile:          # reading has no height: use the profile's
        height, height_unit = num(profile.get("height")), profile.get("heightUnit")
    if bmi and bmi > 0 and height and height > 0:
        cm = height * 2.54 if num(height_unit) == 2 else height
        if 50 <= cm <= 260:
            m2 = (cm / 100) ** 2
            errors = {u: abs(weight * f / m2 - bmi) for u, f in UNIT_FACTORS.items()}
            best = min(errors, key=errors.get)
            if errors[best] <= 1.5:
                return best, f"{best}, matches Renpho BMI"
    code = num(m.get("weightUnit"))
    unit = RENPHO_UNIT_CODES.get(int(code) if code else 1, "kg")
    return unit, f"{unit}, from Renpho unit setting"


def to_weigh_in(m: dict[str, Any], profile: dict[str, Any] | None = None) -> tuple[WeighIn | None, str]:
    """Convert a Renpho reading; returns (weigh-in, '') or (None, reason)."""
    mid, when = m.get("id"), reading_time(m)
    weight = num(m.get("weight"))
    if mid is None or when is None:
        return None, "no id or timestamp"
    if not weight or weight <= 0:
        return None, "no weight"
    unit, note = detect_unit(m, weight, profile)
    factor = UNIT_FACTORS[unit]
    kg = weight * factor
    if not 20 <= kg <= 350:
        return None, f"weight {kg:.1f} kg is out of range"

    def pct(key: str) -> float | None:
        v = num(m.get(key))
        return v if v is not None and 0 < v < 100 else None

    muscle = num(m.get("muscle"))
    muscle_kg = None
    if muscle and muscle > 0:
        # Renpho reports muscle as a percentage;
        # Garmin wants kilograms.
        muscle_kg = kg * muscle / 100 if muscle < 100 else muscle * factor
    bone = num(m.get("bone"))
    bone_kg = bone * factor if bone and bone > 0 else None
    if bone_kg is not None and not 0.3 <= bone_kg <= 15:
        bone_kg = None
    bmr = num(m.get("bmr"))
    age = num(m.get("bodyage"))
    visc = num(m.get("visfat"))
    bmi = num(m.get("bmi"))
    return WeighIn(
        measurement_id=int(mid),
        when=when,
        local_label=str(m.get("localCreatedAt") or when.strftime("%Y-%m-%d %H:%M UTC")),
        kg=kg,
        unit_note=note,
        percent_fat=pct("bodyfat"),
        percent_hydration=pct("water"),
        muscle_kg=muscle_kg if muscle_kg and muscle_kg < kg else None,
        bone_kg=bone_kg,
        basal_met=bmr if bmr and 300 <= bmr <= 6000 else None,
        metabolic_age=int(round(age)) if age and 5 <= age <= 120 else None,
        visceral_fat_rating=int(round(visc)) if visc and 1 <= visc <= 59 else None,
        bmi=bmi if bmi and 5 <= bmi <= 100 else None,
    ), ""


def fit_value(x: float | None, scale: int) -> float | None:
    """garminconnect's FIT encoder truncates value*scale to an int, so 70.13 kg
    (7012.999...) would become 70.12. Hand it a value that lands safely
    inside the right integer instead."""
    if x is None:
        return None
    return (round(x * scale) + 0.5) / scale


# -------------------------------------------------------------- state -------

def handled_ids(user_id: int) -> set[int]:
    if not SYNCED_CSV.exists():
        return set()
    out = set()
    with SYNCED_CSV.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            try:
                if int(row["UserId"]) == user_id:
                    out.add(int(row["MeasurementId"]))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def _append_csv(path: Path, header: list[str], row: list[Any]) -> None:
    new = not path.exists()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(header)
        w.writerow(row)


def mark_handled(user_id: int, w: WeighIn | None, measurement_id: int, ts: int, result: str) -> None:
    # Columns: UserId, MeasurementId, Timestamp.
    _append_csv(SYNCED_CSV, ["UserId", "MeasurementId", "Timestamp"], [user_id, measurement_id, ts])
    _append_csv(
        UPLOADS_CSV,
        ["SyncedAtUtc", "Result", "MeasurementId", "MeasuredAtUtc", "Kg", "FatPct", "WaterPct",
         "MuscleKg", "BoneKg", "BMI", "BMR", "VisceralFat", "MetabolicAge", "Unit"],
        [datetime.now(timezone.utc).isoformat(timespec="seconds"), result, measurement_id,
         w.when.isoformat() if w else "", f"{w.kg:.2f}" if w else "",
         *(("" if v is None else (f"{v:.2f}" if isinstance(v, float) else v)) for v in (
             (w.percent_fat, w.percent_hydration, w.muscle_kg, w.bone_kg, w.bmi,
              w.basal_met, w.visceral_fat_rating, w.metabolic_age) if w else (None,) * 8)),
         w.unit_note if w else ""],
    )


# ----------------------------------------------------------------- Garmin --

class NeedsMfa(Exception):
    pass


def _garmin():
    import garminconnect
    return garminconnect


def _token_file() -> Path:
    return TOKEN_DIR / "garmin_tokens.json"


def _prompt_code() -> str:
    code = input("Garmin sent you a verification code. Enter it: ").strip()
    if not re.fullmatch(r"\d{4,8}", code):
        raise UserError("that doesn't look like a Garmin code (digits only)")
    return code


def garmin_login(creds: dict[str, str], *, interactive: bool, force: bool = False):
    """Return a logged-in garminconnect.Garmin, using saved tokens when possible."""
    gc = _garmin()
    email = need(creds, "GARMIN_USERNAME")
    password = creds.get("GARMIN_PASSWORD") or None
    TOKEN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)

    if _token_file().exists() and not force:
        g = gc.Garmin(email, None, return_on_mfa=True)
        try:
            status, _ = g.login(tokenstore=str(TOKEN_DIR))
            if status is None and getattr(g, "display_name", None):
                return g
        except gc.GarminConnectAuthenticationError as e:
            log.warning("Saved Garmin login no longer works (%s)", e)
        except gc.GarminConnectTooManyRequestsError:
            raise
        log.info("Signing in to Garmin again")

    if not password:
        raise UserError("no working Garmin login is saved and GARMIN_PASSWORD is empty; "
                        "add it to the credentials file and run auth-garmin")
    g = gc.Garmin(email, password, return_on_mfa=True)
    status, state = g.login()
    if status == "needs_mfa":
        if not interactive:
            write_private(MFA_STATE, json.dumps({"created": time.time(), "state": state}))
            raise NeedsMfa()
        g.resume_login(state, _prompt_code())
    g.client.dump(str(TOKEN_DIR))
    # Reload through the normal path so the profile is loaded and token
    # refreshes are saved back to disk.
    g = gc.Garmin(email, None, return_on_mfa=True)
    g.login(tokenstore=str(TOKEN_DIR))
    return g


def garmin_finish_mfa(creds: dict[str, str], code: str):
    gc = _garmin()
    email = need(creds, "GARMIN_USERNAME")
    if not MFA_STATE.exists():
        raise UserError("no Garmin login is waiting for a code; run auth-garmin first")
    saved = json.loads(MFA_STATE.read_text(encoding="utf-8"))
    age = time.time() - float(saved.get("created", 0))
    if age > MFA_STATE_MAX_AGE_S:
        MFA_STATE.unlink(missing_ok=True)
        raise UserError("that Garmin login request is too old; run auth-garmin again for a new code")
    g = gc.Garmin(email, None, return_on_mfa=True)
    g.resume_login(saved["state"], code)
    TOKEN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    g.client.dump(str(TOKEN_DIR))
    MFA_STATE.unlink(missing_ok=True)
    return g


def mfa_pending_recently() -> bool:
    try:
        saved = json.loads(MFA_STATE.read_text(encoding="utf-8"))
        return time.time() - float(saved.get("created", 0)) < MFA_STATE_MAX_AGE_S
    except (OSError, ValueError):
        return False


_HTTP_STATUS_RE = re.compile(r"API Error (\d{3})")


def garmin_upload(g, w: WeighIn) -> str:
    gc = _garmin()
    try:
        reply = g.add_body_composition(
            timestamp=w.when.isoformat(),
            weight=fit_value(w.kg, 100),
            percent_fat=fit_value(w.percent_fat, 100),
            percent_hydration=fit_value(w.percent_hydration, 100),
            bone_mass=fit_value(w.bone_kg, 100),
            muscle_mass=fit_value(w.muscle_kg, 100),
            basal_met=fit_value(w.basal_met, 4),
            metabolic_age=w.metabolic_age,
            visceral_fat_rating=w.visceral_fat_rating,
            bmi=fit_value(w.bmi, 10),
        )
    except gc.GarminConnectConnectionError as e:
        m = _HTTP_STATUS_RE.search(str(e))
        if m and m.group(1) == "409":
            return "duplicate"
        raise
    result = (reply or {}).get("detailedImportResult") or {}
    failures = result.get("failures") or []
    if failures:
        raise RuntimeError("Garmin rejected the upload: " + json.dumps(failures)[:400])
    return "uploaded"


# --------------------------------------------------------------- commands --

def print_table(rows: list[WeighIn]) -> None:
    print(f"  {'Measured (Renpho local time)':<28} {'kg':>7} {'lb':>7} {'fat%':>5} {'water%':>6} {'BMI':>5}  unit")
    for w in rows:
        f = lambda v, p=1: "" if v is None else f"{v:.{p}f}"  # noqa: E731
        print(f"  {w.local_label:<28} {w.kg:7.2f} {w.kg / LB_KG:7.1f} {f(w.percent_fat):>5} "
              f"{f(w.percent_hydration):>6} {f(w.bmi):>5}  {w.unit_note}")


def run_sync(*, dry_run: bool, interactive: bool) -> int:
    creds = read_credentials()
    renpho = Renpho(need(creds, "RENPHO_USERNAME"), need(creds, "RENPHO_PASSWORD"))
    user_id = renpho.resolve_user(creds.get("RENPHO_PROFILE", ""))

    since = None
    if os.environ.get("SYNC_SINCE", "").strip():
        try:
            since = datetime.fromisoformat(os.environ["SYNC_SINCE"].strip()).replace(tzinfo=timezone.utc)
        except ValueError:
            raise UserError("SYNC_SINCE must be a date like 2026-01-31") from None

    readings: dict[int, dict[str, Any]] = {}
    skipped_types: dict[str, int] = {}
    for table in renpho.scale_tables():
        user_ids = {int(u) for u in (table.get("userIds") or []) if str(u).lstrip("-").isdigit()}
        if user_id not in user_ids or not table.get("tableName"):
            continue
        for m in renpho.readings(user_id, int(num(table.get("count")) or 0), table["tableName"]):
            owner = m.get("bUserId")
            if owner not in (None, "") and str(owner) != str(user_id):
                continue
            dtype = m.get("deviceType")
            if dtype and str(dtype) not in SCALE_DEVICE_TYPES:
                skipped_types[str(dtype)] = skipped_types.get(str(dtype), 0) + 1
                continue
            if m.get("id") is not None:
                readings[int(m["id"])] = m
    if skipped_types:
        log.info("Ignored readings from non-scale device types: %s", skipped_types)
    if not readings:
        log.info("No Renpho scale readings found for this profile")
        return 0

    done = handled_ids(user_id)
    pending = [m for mid, m in readings.items() if mid not in done]
    epoch = datetime.fromtimestamp(0, tz=timezone.utc)
    pending.sort(key=lambda m: reading_time(m) or epoch)   # handles s and ms timestamps
    if since:
        pending = [m for m in pending if (reading_time(m) or since) >= since]
    if not pending:
        log.info("No new readings (%d already synced)", len(readings))
        return 0

    good: list[tuple[WeighIn, dict[str, Any]]] = []
    bad: list[tuple[dict[str, Any], str]] = []
    for m in pending:
        w, why = to_weigh_in(m, renpho.profile)
        (good.append((w, m)) if w else bad.append((m, why)))
    log.info("%d new reading(s)%s", len(good), f", {len(bad)} unusable" if bad else "")
    print_table([w for w, _ in good])

    if dry_run:
        log.info("DRY RUN: nothing was uploaded and nothing was marked as synced")
        return 0

    for m, why in bad:
        log.warning("Skipping reading %s: %s", m.get("id"), why)
        mark_handled(user_id, None, int(m["id"]), int(num(m.get("timeStamp")) or 0), f"skipped: {why}")
    if not good:
        return 0

    if not interactive and not _token_file().exists() and mfa_pending_recently():
        log.warning("A Garmin login is waiting for its MFA code; run 'rgs mfa <code>'. Not uploading yet.")
        return 1
    try:
        g = garmin_login(creds, interactive=interactive)
    except NeedsMfa:
        log.warning("Garmin wants a verification code and has just sent it to you. "
                    "Within 30 minutes run:  rgs mfa <code>   (Docker tab -> Console), then: rgs sync")
        return 1

    uploaded = 0
    for w, m in good:
        result = garmin_upload(g, w)
        mark_handled(user_id, w, w.measurement_id, int(num(m.get("timeStamp")) or 0), result)
        uploaded += result == "uploaded"
        log.info("%s %s: %.2f kg", "Uploaded" if result == "uploaded" else "Already on Garmin:",
                 w.local_label, w.kg)
        time.sleep(random.uniform(1.0, 1.5))
    log.info("Done: %d uploaded", uploaded)
    return 0


def cmd_loop() -> int:
    raw = os.environ.get("SYNC_INTERVAL_MINUTES", "360").strip()
    if not raw.isdigit() or int(raw) < 15:
        raise UserError("SYNC_INTERVAL_MINUTES must be a whole number, at least 15")
    interval = int(raw)
    dry = env_bool("DRY_RUN")
    log.info("Syncing every %d minutes%s", interval, " (DRY_RUN: nothing will be uploaded)" if dry else "")
    while True:
        try:
            run_sync(dry_run=dry, interactive=False)
        except UserError as e:
            log.error("%s", e)
        except Exception as e:  # keep the loop alive; the next run may work
            log.error("Sync failed: %s: %s", type(e).__name__, e, exc_info=env_bool("RGS_DEBUG"))
        log.info("Next sync in %d minutes", interval)
        time.sleep(interval * 60)


def cmd_auth_garmin() -> int:
    creds = read_credentials()
    try:
        g = garmin_login(creds, interactive=sys.stdin.isatty(), force=False)
    except NeedsMfa:
        print("Garmin sent you a verification code. Within 30 minutes run:  rgs mfa <code>")
        return 1
    print(f"Logged in to Garmin as: {g.full_name or g.display_name}")
    return 0


def cmd_mfa(code: str) -> int:
    if not re.fullmatch(r"\d{4,8}", code or ""):
        raise UserError("usage: rgs mfa <code>   (digits only, e.g. rgs mfa 123456)")
    g = garmin_finish_mfa(read_credentials(), code)
    print(f"Logged in to Garmin as: {g.full_name or g.display_name}")
    return 0


def cmd_auth_renpho() -> int:
    creds = read_credentials()
    r = Renpho(need(creds, "RENPHO_USERNAME"), need(creds, "RENPHO_PASSWORD"))
    user = r.login()
    print(f"Logged in to Renpho as: {user.get('accountName') or user.get('email')} (user id {r.user_id})")
    members = [m.get("accountName") for m in r.family_members() if m.get("accountName")]
    if members:
        print("Family profiles (use one as RENPHO_PROFILE): " + ", ".join(members))
    return 0


def main(argv: list[str] | None = None) -> int:
    debug = env_bool("RGS_DEBUG")
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO, format="%(asctime)s [rgs] %(levelname)s %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%SZ")
    logging.Formatter.converter = time.gmtime
    for noisy in ("urllib3", "garminconnect"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if debug else logging.WARNING)
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    parser = argparse.ArgumentParser(prog="rgs", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", default="loop",
                        choices=["loop", "sync", "dry-run", "auth-garmin", "mfa", "auth-renpho"])
    parser.add_argument("code", nargs="?", help="MFA code (for: mfa)")
    args = parser.parse_args(argv)

    if not DATA_DIR.is_dir() or not os.access(DATA_DIR, os.W_OK):
        log.error("%s is not writable by uid %d:%d. On Unraid run: chown -R 99:100 "
                  "/mnt/user/appdata/renpho-garmin-sync/data", DATA_DIR, os.getuid(), os.getgid())
        return 1
    try:
        if args.command == "loop":
            return cmd_loop()
        if args.command == "sync":
            return run_sync(dry_run=env_bool("DRY_RUN"), interactive=sys.stdin.isatty())
        if args.command == "dry-run":
            return run_sync(dry_run=True, interactive=False)
        if args.command == "auth-garmin":
            return cmd_auth_garmin()
        if args.command == "mfa":
            return cmd_mfa(args.code or "")
        if args.command == "auth-renpho":
            return cmd_auth_renpho()
    except UserError as e:
        log.error("%s", e)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        log.error("%s: %s", type(e).__name__, e, exc_info=debug)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
