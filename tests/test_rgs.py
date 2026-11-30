"""End-to-end tests for rgs.py against a fake Renpho server and a fake Garmin."""
import contextlib
import csv
import io
import json
import os
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "build"))

WORK = Path(tempfile.mkdtemp(prefix="rgs-test-"))
DATA = WORK / "data"
DATA.mkdir(mode=0o700)
CRED = WORK / "credentials.env"
os.environ["RGS_CREDENTIALS_FILE"] = str(CRED)
os.environ["RGS_DATA_DIR"] = str(DATA)

import fake_garminconnect as fgc  # noqa: E402
import mock_renpho  # noqa: E402

sys.modules["garminconnect"] = fgc
import rgs  # noqa: E402

srv = mock_renpho.start()
rgs.RENPHO_BASE = f"http://127.0.0.1:{srv.server_address[1]}"

fails = 0


def check(name, cond, detail=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"   -> {detail}"))
    fails += 0 if cond else 1


GARMIN_PW = "g4rmin pw with spaces & \"quotes\""
CRED.write_text(
    "# test credentials\r\n"
    "GARMIN_USERNAME = yuliya@example.com\r\n"
    f"GARMIN_PASSWORD={GARMIN_PW}\r\n"
    f"RENPHO_USERNAME={mock_renpho.EMAIL}\r\n"
    f"RENPHO_PASSWORD={mock_renpho.PASSWORD}\r\n"
    "RENPHO_PROFILE=\r\n")
SECRETS = [GARMIN_PW, mock_renpho.PASSWORD, "Pa ss", "g4rmin"]


def run(*argv, env=None):
    old = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    out, err = io.StringIO(), io.StringIO()
    import logging
    root = logging.getLogger()
    for h in root.handlers[:]:
        root.removeHandler(h)
    handler = logging.StreamHandler(err)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = rgs.main(list(argv))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        del handler
    text = out.getvalue() + err.getvalue()
    return rc, text


def synced_ids():
    if not rgs.SYNCED_CSV.exists():
        return set()
    with rgs.SYNCED_CSV.open() as fh:
        return {int(r["MeasurementId"]) for r in csv.DictReader(fh)}


all_output = []

# 1. Renpho login works even though login.timeStamp is a number
rc, out = run("auth-renpho"); all_output.append(out)
check("auth-renpho succeeds with numeric login.timeStamp", rc == 0 and "Yuliya" in out, out)
check("auth-renpho lists family profiles", "Family profiles" in out and "Kid" in out, out)
login_req = [r for r in mock_renpho.STATE.requests if r[0].endswith("user/login")][-1]
check("password containing \" # $ ` \\ and spaces arrives intact", json.loads(login_req[2])["login"]["password"] == mock_renpho.PASSWORD)
check("login sends appVersion + platform, no token",
      login_req[1].get("appVersion") == rgs.RENPHO_APP_VERSION and login_req[1].get("platform") == rgs.RENPHO_PLATFORM
      and "token" not in login_req[1], login_req[1])
tt = [r for r in mock_renpho.STATE.requests if r[0].endswith("getTokenTime")][-1]
check("getTokenTime sends token, no platform", tt[1].get("token") == mock_renpho.TOKEN and "platform" not in tt[1], tt[1])
check("client sends the expected User-Agent", login_req[1].get("User-Agent") == "RestSharp/112.0.0.0", login_req[1].get("User-Agent"))

# 2. dry-run: lists readings, uploads nothing, marks nothing, never touches Garmin
mock_renpho.STATE.expire_next_query = True   # also exercises the session-expiry retry
logins_before = mock_renpho.STATE.logins
rc, out = run("dry-run"); all_output.append(out)
check("dry-run exits 0", rc == 0, out)
check("dry-run shows 52 usable + 1 unusable (non-scale and family readings excluded)", "52 new reading(s), 1 unusable" in out, out)
check("dry-run marks nothing as synced", synced_ids() == set(), synced_ids())
check("dry-run never contacts Garmin", fgc.CALLS["credential_logins"] == 0 and fgc.CALLS["token_logins"] == 0, fgc.CALLS)
check("expired Renpho session -> logs in again and retries", mock_renpho.STATE.logins == logins_before + 2, mock_renpho.STATE.logins - logins_before)
pages = [json.loads(r[2])["pageNum"] for r in mock_renpho.STATE.requests if r[0].endswith("queryAllMeasureDataList")]
check("reads more than one page of history", max(pages) >= 2, pages)
dc = [r for r in mock_renpho.STATE.requests if r[0].endswith("device/count")][-1]
check("device/count sends an encrypted empty body and platform header", dc[2] == "" and dc[1].get("platform") == rgs.RENPHO_PLATFORM)

# 3. first real sync: Garmin needs MFA, not interactive -> state saved, nothing uploaded
rc, out = run("sync"); all_output.append(out)
check("sync without Garmin login asks for MFA and stops (exit 1)", rc == 1 and "rgs mfa <code>" in out, out)
check("MFA state saved with mode 0600", rgs.MFA_STATE.exists() and stat.S_IMODE(rgs.MFA_STATE.stat().st_mode) == 0o600)
check("only the unusable reading was marked (as skipped)", synced_ids() == {5}, synced_ids())
check("no uploads yet", fgc.CALLS["uploads"] == [])

# 4. running again right away must not trigger a second MFA email
before = fgc.CALLS["credential_logins"]
rc, out = run("sync"); all_output.append(out)
check("pending MFA -> no new Garmin login attempt", fgc.CALLS["credential_logins"] == before and rc == 1, out)

# 5. wrong code, then right code
rc, out = run("mfa", "000000"); all_output.append(out)
check("wrong MFA code fails and keeps the pending state", rc == 1 and rgs.MFA_STATE.exists(), out)
rc, out = run("mfa", "12; rm -rf /"); all_output.append(out)
check("mfa rejects non-digit input", rc != 0, out)
rc, out = run("mfa", "123456"); all_output.append(out)
tok = rgs.TOKEN_DIR / "garmin_tokens.json"
check("right MFA code logs in", rc == 0 and "Logged in to Garmin as: Yuliya Test" in out, out)
check("Garmin token saved 0600 in a 0700 folder", tok.exists() and stat.S_IMODE(tok.stat().st_mode) == 0o600
      and stat.S_IMODE(rgs.TOKEN_DIR.stat().st_mode) == 0o700)
check("MFA state removed after use", not rgs.MFA_STATE.exists())

# 6. real sync with saved token
first_ts = datetime.fromtimestamp(1_760_000_000 + 9 * 86400, tz=timezone.utc).isoformat()
fgc.CONFIG["duplicate_ts"] = first_ts          # one reading is already on Garmin
rc, out = run("sync"); all_output.append(out)
ups = fgc.CALLS["uploads"]
check("sync uploads all new readings except the duplicate", rc == 0 and len(ups) == 51, (rc, len(ups), out[-600:]))
check("used the saved token, no new password login", fgc.CALLS["credential_logins"] == 1, fgc.CALLS)
check("duplicate counted as already on Garmin", "Already on Garmin" in out, out[-400:])
by_ts = {u["timestamp"]: u for u in ups}


def up(rid):
    ts = datetime.fromtimestamp(1_760_000_000 + rid, tz=timezone.utc).isoformat()
    return by_ts.get(ts)


def fit_int(v, scale):  # what garminconnect's encoder will store
    return None if v is None else int(v * scale)


r1, r2, r3, r4 = up(1), up(2), up(3), up(4)
check("r1 stored in kg (BMI check beats the lb unit flag): 70.13 kg", r1 and fit_int(r1["weight"], 100) == 7013, r1)
check("r1 body composition passed through",
      r1 and fit_int(r1["percent_fat"], 100) == 1850 and fit_int(r1["percent_hydration"], 100) == 5520
      and fit_int(r1["muscle_mass"], 100) == round(70.13 * 0.40 * 100) and fit_int(r1["bone_mass"], 100) == 290
      and fit_int(r1["basal_met"], 4) == 1550 * 4 and r1["metabolic_age"] == 31 and r1["visceral_fat_rating"] == 7
      and fit_int(r1["bmi"], 10) == 248, r1)
check("r2 stored in lb (BMI check): 154.6 lb -> 70.13 kg", r2 and fit_int(r2["weight"], 100) == round(154.6 * 0.45359237 * 100), r2)
check("r3 no height on reading -> profile height used -> kg", r3 and fit_int(r3["weight"], 100) == 7013, r3)
check("r4 no BMI -> unit setting (lb) used", r4 and fit_int(r4["weight"], 100) == round(154.6 * 0.45359237 * 100), r4)
r6 = by_ts.get(datetime.fromtimestamp(1_760_000_006, tz=timezone.utc).isoformat())
check("r6 millisecond timestamp + string numbers handled", r6 and fit_int(r6["weight"], 100) == 7100, r6)
check("non-scale device and family readings not uploaded",
      up(7) is None and not any(abs(u["weight"] - 24.0) < 0.1 for u in ups))
check("timestamps are timezone-aware UTC", all(u["timestamp"].endswith("+00:00") for u in ups))
check("uploads oldest first", [u["timestamp"] for u in ups] == sorted(u["timestamp"] for u in ups))
check("every handled reading recorded", synced_ids() == {i for i in range(1, 56) if i not in (7, 8)}, sorted(synced_ids()))
check("state files are 0600", all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (rgs.SYNCED_CSV, rgs.UPLOADS_CSV)))
with rgs.SYNCED_CSV.open() as fh:
    check("measurements.csv has the expected columns", fh.readline().strip() == "UserId,MeasurementId,Timestamp")

# 7. nothing new the second time
n = len(ups)
rc, out = run("sync"); all_output.append(out)
check("second sync finds nothing new", rc == 0 and "No new readings" in out and len(fgc.CALLS["uploads"]) == n, out)

# 8. family profile
rc, out = run("sync", env={"RGS_CREDENTIALS_FILE": str(CRED)})
CRED.write_text(CRED.read_text().replace("RENPHO_PROFILE=", "RENPHO_PROFILE=Kid"))
rc, out = run("sync"); all_output.append(out)
kid = fgc.CALLS["uploads"][n:]
check("RENPHO_PROFILE=Kid uploads only the kid's reading", rc == 0 and len(kid) == 1 and fit_int(kid[0]["weight"], 100) == 2400, (rc, kid, out[-300:]))
CRED.write_text(CRED.read_text().replace("RENPHO_PROFILE=Kid", "RENPHO_PROFILE="))

# 9. SYNC_SINCE on a fresh data folder
shutil.rmtree(DATA); DATA.mkdir(mode=0o700)
fgc.CONFIG["mfa"] = False
rc, out = run("sync", env={"SYNC_SINCE": "2025-11-25"}); all_output.append(out)
since_ups = fgc.CALLS["uploads"][n + 1:]
cutoff = datetime(2025, 11, 25, tzinfo=timezone.utc).isoformat()
check("SYNC_SINCE uploads only readings on/after the date", rc == 0 and since_ups and all(u["timestamp"] >= cutoff for u in since_ups), (rc, len(since_ups), out[-300:]))
check("no-MFA account: password login saved a token", (rgs.TOKEN_DIR / "garmin_tokens.json").exists())

# 10. bad settings
rc, out = run("loop", env={"SYNC_INTERVAL_MINUTES": "5"}); all_output.append(out)
check("interval under 15 minutes refused", rc == 1 and "at least 15" in out, out)
rc, out = run("sync", env={"SYNC_SINCE": "last week"}); all_output.append(out)
check("bad SYNC_SINCE refused clearly", rc == 1 and "SYNC_SINCE" in out, out)
saved = CRED.read_text(); CRED.write_text(saved.replace(mock_renpho.PASSWORD, "wrong"))
rc, out = run("auth-renpho"); all_output.append(out)
check("wrong Renpho password -> clear error, no traceback", rc == 1 and "password error" in out and "Traceback" not in out, out)
CRED.write_text(saved)

# 11. secrets never printed
joined = "\n".join(all_output)
check("no password appears in any output", not any(s in joined for s in SECRETS), [s for s in SECRETS if s in joined])

print(f"\n{'ALL PASSED' if not fails else str(fails) + ' FAILED'}")
srv.shutdown()
sys.exit(1 if fails else 0)
