# Renpho → Garmin sync on Unraid

Copies new Renpho scale readings (weight plus body composition) to Garmin
Connect every 6 hours. Runs as a Compose Manager stack with two containers:

```
 ┌──────── rgs_internal (no internet route) ───────┐     ┌─ rgs_outbound ──────────┐
 │  renpho-garmin-sync ──HTTPS_PROXY──► egress ────┼─────┼──► only:                │
 │  Python, uid 99:100, read-only      tinyproxy   │     │  cloud.renpho.com       │
 └─────────────────────────────────────────────────┘     │  sso / connectapi /     │
                                                         │  diauth / connect       │
                                                         │    .garmin.com          │
                                                         └─────────────────────────┘
```

The whole app is one readable file (`build/rgs.py`) plus 11 pinned packages.

---

## Security review

**Renpho side (`rgs.py`).** It talks to the same encrypted API the Renpho
app uses, with the app's own AES key (public in the app), and only contacts
`cloud.renpho.com`. The encryption was checked byte for byte against
OpenSSL. It reads only the fields it needs, so new or changed fields in
Renpho's replies don't break it. It identifies itself to Renpho as
`GarminRenphoSync`.

**Garmin side (python-garminconnect 0.3.21, reviewed).**
- Contacts only Garmin hosts. The login uses `sso.garmin.com`, the token
  service `diauth.garmin.com`, the API `connectapi.garmin.com`, and a
  token-refresh fallback on `connect.garmin.com`.
- No telemetry, no running other programs, no `eval`/`exec`, no hidden or
  encoded code. Query values are hidden in its error messages.
- It saves the login token with mode 0600 in a 0700 folder and refuses
  symlinked token paths.
- To get past Garmin's Cloudflare protection it **imitates the official
  Garmin Connect apps**, including their app IDs and a browser-like
  connection signature (via `curl_cffi`). That's what makes it work, but it's
  also why Garmin may block it at any time. Both companies' APIs are
  unofficial here.

**Dependencies.** 11 packages, each pinned to an exact version with the
SHA-256 checksum of every published file. pip refuses anything that doesn't
match. As of 2026-11-29 none has a known vulnerability (checked with
`pip-audit`). **Every build re-runs that audit and fails if a known
vulnerability appears.**

**What's stored in `data/`** (folder 0700, files 0600, owner 99:100):

| File | Contents | Sensitivity |
|---|---|---|
| `garmin/garmin_tokens.json` | Garmin login token (renews itself) | **Full access to your Garmin account. Treat it like a password.** |
| `garmin_mfa_pending.json` | Only while an MFA login waits for its code: session cookies | Deleted when used; ignored after 30 min |
| `measurements.csv` | IDs of readings already handled | Low |
| `uploads.csv` | What was sent to Garmin, value by value | Your health data |

Passwords are never written anywhere and never printed. Keep `data/` out
of network shares and of backups you don't trust.

**Container hardening:** no internet route except through the allowlist
proxy, read-only root filesystem, no Linux capabilities, `no-new-privileges`,
uid 99, no published ports, memory and process limits, credentials as a
Docker secret (not in environment variables or `docker inspect`).

### Weight units, checked rather than guessed

Trusting Renpho's unit setting alone could upload the wrong weight: if
Renpho stores kilograms but your app is set to pounds, the number would be
converted when it shouldn't be. So each reading is checked against the BMI
Renpho reports: the app picks whichever unit (kg, lb or stone) reproduces
Renpho's own BMI from your height. It falls back to the unit setting only
when it can't check. The table printed on each run shows the value in kg and
lb and how the unit was decided. **Run with `DRY_RUN=true` first and compare
a few rows with the Renpho app.**

### What was tested

Tested in the review environment:
- Encryption against OpenSSL.
- 46 end-to-end checks against a fake Renpho server speaking the real
  encrypted protocol, including a number-valued `timeStamp` like the one
  Renpho sends now, unit detection, paging, family profiles, session expiry,
  the MFA flow, duplicates, `SYNC_SINCE`, and passwords with `" # $ \` and
  spaces.
- garminconnect's real upload function, with the file decoded by **Garmin's
  official FIT decoder**: every value and the timestamp come back exactly.
- The real compose stack with the app inside: uid 99, read-only filesystem,
  secrets mount, and traffic only through the proxy.

It has also run against the real Renpho and Garmin servers: the first sync
on 2026-11-29 logged in to both and uploaded the reading history.

The tests are in `tests/` (`python tests/test_rgs.py`; `test_fit.py` also
needs `pip install garmin-fit-sdk`).

---

## Setup

In the Unraid terminal:

```sh
mkdir -p /mnt/user/appdata/renpho-garmin-sync
```

From this folder on your computer, copy the project files over:

```sh
scp -r build egress docker-compose.yml credentials.env.example \
    root@<your-server>.local:/mnt/user/appdata/renpho-garmin-sync/
```

Back in the Unraid terminal: lock down the files, then create
`credentials.env` and `data/`:

```sh
cd /mnt/user/appdata/renpho-garmin-sync
chown root:root . build egress build/* egress/* docker-compose.yml credentials.env.example
chmod 755 . build egress
chmod 644 build/* egress/* docker-compose.yml credentials.env.example
cp credentials.env.example credentials.env && nano credentials.env
mkdir -p data && chown 99:100 credentials.env data && chmod 600 credentials.env && chmod 700 data
```

### Compose Manager

1. Install **Docker Compose Manager** from the Apps tab. In the Docker tab's
   *Compose* section: **Add New Stack** → gear → **Edit Stack** →
   **Compose File** → paste in `docker-compose.yml` → **Save**.
2. *Recommended:* in the stack's env editor add `DRY_RUN=true`.
3. **Compose Up**. It builds both images, which takes a minute or two. Turn
   on **Autostart** for the stack.
4. Log in to Garmin once: Docker tab → `renpho-garmin-sync` icon →
   **Console**, then:

   ```sh
   rgs auth-garmin
   ```

   If your account uses MFA, it asks for the code Garmin just sent you.
   Type it in, and you should see `Logged in to Garmin as: <your name>`.
5. Check the logs. With `DRY_RUN=true` you'll see the table of readings that
   would be uploaded. When the numbers match the Renpho app, set
   `DRY_RUN=false` (or remove it), click **Compose Up** again, and run
   `rgs sync` in the Console to upload now instead of in 6 hours.

---

## Settings

Set these in Compose Manager's env editor (or a `.env` file next to the
compose file):

| Variable | Default | Meaning |
|---|---|---|
| `RGS_DIR` | `/mnt/user/appdata/renpho-garmin-sync` | Where `build/`, `egress/`, `credentials.env` and `data/` live |
| `SYNC_INTERVAL_MINUTES` | `360` | How often to sync (minimum 15) |
| `DRY_RUN` | `false` | `true` = list new readings, upload nothing, mark nothing |
| `SYNC_SINCE` | *(empty)* | e.g. `2026-01-01`: ignore readings before this date (UTC) |

Credentials are re-read on every sync, so password changes don't need a
restart.

## Commands

Run these from the Docker tab Console, or in the terminal as
`docker exec -it renpho-garmin-sync rgs <command>`:

| Command | What it does |
|---|---|
| `rgs sync` | Sync once now |
| `rgs dry-run` | Show new readings and what would be uploaded; upload nothing |
| `rgs auth-garmin` | Log in to Garmin; asks for the MFA code if needed |
| `rgs mfa <code>` | Finish a Garmin login started by the background sync (see below) |
| `rgs auth-renpho` | Test the Renpho login and list family profiles |

If the background sync ever needs a new Garmin login and your account uses
MFA, Garmin emails or texts you a code. The log then says:
`Garmin wants a verification code ... run: rgs mfa <code>`. Run that within
30 minutes, then `rgs sync`. Or simply run `rgs auth-garmin` in the Console
whenever is convenient.

## Troubleshooting

- **`/data is not writable by uid 99:100`**: run `chown -R 99:100 data && chmod 700 data`.
- **`credentials file ... not readable`**: run `chown 99:100 credentials.env && chmod 600 credentials.env`.
- **Garmin login fails with 403 or "rate limited"**: Garmin's bot protection.
  Wait an hour and try `rgs auth-garmin` again. If it keeps failing, Garmin
  has probably changed something. Updating garminconnect in
  `build/requirements.txt` to a newer version usually fixes it (the
  checksums need regenerating too).
- **A host is refused in `docker logs renpho-garmin-sync-egress`**
  (`Proxying refused on filtered domain`): if it's a genuine Garmin or Renpho
  host, add it to `egress/allowlist`, then **Update Stack**.
- **More detail**: add `RGS_DEBUG=1` to the env to get full error traces.
