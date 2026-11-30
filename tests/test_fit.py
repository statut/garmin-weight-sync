import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "build"))
from datetime import datetime, timezone
import garminconnect
from garmin_fit_sdk import Decoder, Stream
import rgs

g = garminconnect.Garmin("someone@example.com", "unused")
captured = {}
def fake_post(domain, url, files=None, api=False, **kw):
    captured.update(domain=domain, url=url, name=files["file"][0], data=files["file"][1])
    return {"detailedImportResult": {"successes": [{}], "failures": []}}
g.client.post = fake_post

when = datetime(2026, 11, 29, 12, 34, 56, tzinfo=timezone.utc)
w = rgs.WeighIn(measurement_id=1, when=when, local_label="", kg=70.13, unit_note="",
                percent_fat=18.53, percent_hydration=55.2, muscle_kg=28.05, bone_kg=2.93,
                basal_met=1550, metabolic_age=31, visceral_fat_rating=7, bmi=24.8)
print("upload result:", rgs.garmin_upload(g, w), "| endpoint:", captured["url"])

msgs, errors = Decoder(Stream.from_byte_array(bytearray(captured["data"]))).read()
print("decoder errors:", errors or "none", "| integrity ok:",
      Decoder(Stream.from_byte_array(bytearray(captured["data"]))).check_integrity())
ws = msgs["weight_scale_mesgs"][0]
expect = {"weight": 70.13, "percent_fat": 18.53, "percent_hydration": 55.2, "muscle_mass": 28.05,
          "bone_mass": 2.93, "basal_met": 1550.0, "metabolic_age": 31, "visceral_fat_rating": 7, "bmi": 24.8}
bad = 0
for k, v in expect.items():
    got = ws.get(k)
    ok = got is not None and abs(float(got) - v) < 1e-6
    bad += not ok
    print(f"  {'OK ' if ok else 'BAD'} {k:20s} sent {v:<8} decoded {got}")
ts = ws["timestamp"]
ok = ts == when
bad += not ok
print(f"  {'OK ' if ok else 'BAD'} timestamp            sent {when.isoformat()} decoded {ts.isoformat() if hasattr(ts,'isoformat') else ts}")
print("file_id:", {k: msgs['file_id_mesgs'][0].get(k) for k in ('type', 'manufacturer')})
# the truncation case: without the fix, 70.13 would decode as 70.12
from garminconnect.fit import FitEncoderWeight
e = FitEncoderWeight(); e.write_file_info(); e.write_file_creator(); e.write_device_info(when)
e.write_weight_scale(when, weight=70.13); e.finish()
raw = Decoder(Stream.from_byte_array(bytearray(e.getvalue()))).read()[0]["weight_scale_mesgs"][0]["weight"]
print(f"library without the rounding fix: 70.13 -> {raw}")
sys.exit(1 if bad else 0)
