"""Fake cloud.renpho.com speaking the real AES-encrypted protocol, for tests."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "build"))
sys.dont_write_bytecode = True
from rgs import aes_decrypt, aes_encrypt  # noqa: E402

EMAIL, PASSWORD = "me+renpho@example.com", 'Pa ss"wo#rd$`x\\'
TOKEN, UID, KID = "tok-abc", 1001, 2002
HEIGHT = 168.0


def bmi(kg, cm=HEIGHT):
    return round(kg / (cm / 100) ** 2, 1)


def make_readings():
    rows = {}
    T0 = 1_760_000_000  # Oct 2025
    # r1: stored in kg although the user displays lb (weightUnit=2); BMI proves kg
    rows[1] = dict(id=1, bUserId=UID, timeStamp=T0 + 1, weight=70.13, weightUnit=2, height=HEIGHT,
                   heightUnit=1, bmi=bmi(70.13), bodyfat=18.5, water="55.2", muscle=40.0, bone=2.9,
                   bmr=1550, bodyage=31, visfat=7, deviceType="00034", localCreatedAt="2025-10-09 05:46:41")
    # r2: stored in lb; BMI proves lb
    rows[2] = dict(id=2, bUserId=UID, timeStamp=T0 + 2, weight=154.6, weightUnit=2, height=HEIGHT,
                   heightUnit=1, bmi=bmi(154.6 * 0.45359237), deviceType="00034")
    # r3: no height on the reading -> uses the profile height from login
    rows[3] = dict(id=3, bUserId=UID, timeStamp=T0 + 3, weight=70.13, weightUnit=2, bmi=bmi(70.13),
                   deviceType="00034")
    # r4: no BMI -> falls back to the unit setting (lb)
    rows[4] = dict(id=4, bUserId=UID, timeStamp=T0 + 4, weight=154.6, weightUnit=2, deviceType="00034")
    # r5: no weight -> skipped
    rows[5] = dict(id=5, bUserId=UID, timeStamp=T0 + 5, weight=None, deviceType="00034")
    # r6: millisecond timestamp, numbers as strings
    rows[6] = dict(id=6, bUserId=str(UID), timeStamp=(T0 + 6) * 1000, weight="71.0", weightUnit="1",
                   height="168", heightUnit="1", bmi="25.2", deviceType="00034")
    # r7: not a scale device -> ignored
    rows[7] = dict(id=7, bUserId=UID, timeStamp=T0 + 7, weight=70.0, deviceType="00099")
    # r8: family member's reading in the same table
    rows[8] = dict(id=8, bUserId=KID, timeStamp=T0 + 8, weight=24.0, weightUnit=1, height=120,
                   heightUnit=1, bmi=bmi(24.0, 120), deviceType="00034")
    # r9..r55: filler, enough to need two pages
    for i in range(9, 56):
        kg = 70 + (i % 10) * 0.1
        rows[i] = dict(id=i, bUserId=UID, timeStamp=T0 + 86400 * i, weight=kg, weightUnit=1,
                       height=HEIGHT, heightUnit=1, bmi=bmi(kg), bodyfat=19.0, deviceType="00002")
    return rows


class State:
    def __init__(self):
        self.readings = make_readings()
        self.requests = []          # (path, headers, decrypted payload)
        self.logins = 0
        self.expire_next_query = False


STATE = State()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code=101, data=None, msg="success", http=200, encrypt=True):
        body = {"code": code, "msg": msg}
        if data is not None:
            body["data"] = aes_encrypt(json.dumps(data).encode()) if encrypt else data
        raw = json.dumps(body).encode()
        self.send_response(http)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        enc = json.loads(raw)["encryptData"]
        payload = aes_decrypt(enc).decode()
        STATE.requests.append((self.path, dict(self.headers), payload))
        p = self.path.lstrip("/")
        authed = self.headers.get("token") == TOKEN and self.headers.get("userId") == str(UID)

        if p == "renpho-aggregation/user/login":
            body = json.loads(payload)
            if body["login"]["email"] != EMAIL or body["login"]["password"] != PASSWORD:
                return self.reply(code=104, msg="password error")
            STATE.logins += 1
            # timeStamp as a NUMBER, as Renpho sends it now
            return self.reply(data={"login": {"id": UID, "token": TOKEN, "accountName": "Yuliya",
                                              "email": EMAIL, "timeStamp": 1764460000123,
                                              "height": HEIGHT, "heightUnit": 1, "weightUnit": 2},
                                    "brandList": [], "isNew": False})
        if not authed:
            return self.reply(code=401, msg="token invalid")
        if p == "RenphoHealth/app/sync/getTokenTime":
            return self.reply(data={"issAt": 1, "expAt": 9_999_999_999_999, "userId": UID, "token": TOKEN})
        if p == "renpho-aggregation/device/count":
            assert payload == "", payload
            return self.reply(data={"scale": [{"userIds": [UID, KID], "count": 56, "tableName": "t_a"},
                                              {"userIds": [3003], "count": 1, "tableName": "t_other"}],
                                    "girth": 0, "treadmill": {"total": 0}})
        if p == "RenphoHealth/centerUser/queryFamilyMemberList":
            return self.reply(data=[{"id": KID, "accountName": "Kid", "height": 120, "heightUnit": 1}])
        if p == "RenphoHealth/scale/queryAllMeasureDataList":
            if STATE.expire_next_query:
                STATE.expire_next_query = False
                return self.reply(code=401, msg="token expired")
            q = json.loads(payload)
            uid = int(q["userIds"][0])
            rows = [r for r in STATE.readings.values() if str(r["bUserId"]) in (str(uid),) or
                    (uid == UID and r["bUserId"] == KID and False)]
            # the real API filters by userIds; include the family row in the main user's
            # result too, to check the client filters by bUserId itself
            if uid == UID:
                rows.append(STATE.readings[8])
            rows.sort(key=lambda r: r["id"])
            n, size = q["pageNum"], q["pageSize"]
            return self.reply(data=rows[(n - 1) * size: n * size])
        return self.reply(code=404, msg="unknown path " + p)


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
