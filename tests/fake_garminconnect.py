"""Stand-in for the garminconnect package with the same API surface rgs uses."""
import json
import os
from pathlib import Path


class GarminConnectConnectionError(Exception):
    pass


class GarminConnectTooManyRequestsError(Exception):
    pass


class GarminConnectAuthenticationError(Exception):
    pass


CONFIG = {"mfa": True, "code": "123456", "duplicate_ts": None}
CALLS = {"credential_logins": 0, "token_logins": 0, "resume": 0, "uploads": []}


class _Client:
    def __init__(self, owner):
        self.owner = owner

    def dump(self, path):
        assert self.owner._authed, "dump() before login"
        p = Path(path)
        p.mkdir(mode=0o700, exist_ok=True)
        f = p / "garmin_tokens.json"
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"valid": True, "email": self.owner.username}, fh)


class Garmin:
    def __init__(self, email=None, password=None, is_cn=False, prompt_mfa=None, return_on_mfa=False, **kw):
        self.username, self.password, self.return_on_mfa = email, password, return_on_mfa
        self.client = _Client(self)
        self.display_name = self.full_name = None
        self._authed = False

    def _profile(self):
        self.display_name, self.full_name = "yuliya123", "Yuliya Test"

    def login(self, tokenstore=None):
        if tokenstore:
            f = Path(tokenstore) / "garmin_tokens.json"
            if f.exists() and json.loads(f.read_text()).get("valid"):
                CALLS["token_logins"] += 1
                self._authed = True
                self._profile()
                return None, None
            if not (self.username and self.password):
                raise GarminConnectAuthenticationError("Username and password are required")
        if not (self.username and self.password):
            raise GarminConnectAuthenticationError("Username and password are required")
        CALLS["credential_logins"] += 1
        if CONFIG["mfa"]:
            return "needs_mfa", {"flow": "mobile", "cookies": [{"name": "SESSION", "value": "x"}]}
        self._authed = True
        return None, None   # like the real library: no profile, no dump with return_on_mfa

    def resume_login(self, client_state, mfa_code):
        CALLS["resume"] += 1
        assert client_state["flow"] == "mobile"
        if mfa_code != CONFIG["code"]:
            raise GarminConnectAuthenticationError("MFA code rejected")
        self._authed = True
        self._profile()
        return None, None

    def add_body_composition(self, timestamp, weight, **kw):
        assert self._authed and self.display_name, "upload without a loaded login"
        if CONFIG["duplicate_ts"] and timestamp == CONFIG["duplicate_ts"]:
            raise GarminConnectConnectionError("API Error 409 - Conflict: duplicate")
        CALLS["uploads"].append(dict(timestamp=timestamp, weight=weight, **kw))
        return {"detailedImportResult": {"successes": [{"internalId": len(CALLS["uploads"])}], "failures": []}}
