"""Drive the app bridge (what the UI calls) end-to-end against the fake A3s phone."""
import json, os, shutil, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp()
os.environ["CONDUIT_DATA"] = DATA
json.dump({"models": [m for m in json.load(open(os.path.join(HERE, "..", "models.json")))["models"] if m["id"] == "oppo-a3s"]},
          open(os.path.join(DATA, "models.json"), "w"))
src = open(os.path.join(HERE, "test_a3s.py")).read()
exec(src.split("def case(")[0])          # builds fake A3s firmware + fake edl, imports core as F
sys.path.insert(0, os.path.join(HERE, ".."))
import app  # noqa: E402

events = []
class Win:
    def evaluate_js(self, js):
        events.extend(json.loads(js[len("window.onEvents("):-1]))

api = app.Api(); api._window = Win()
F.detect_edl_port = lambda: "COM7 - Qualcomm HS-USB QDLoader 9008"
app.core.detect_edl_port = F.detect_edl_port

def wait(kind, t=20):
    end = time.time() + t
    while time.time() < end:
        hit = [d for k, d in events if k == kind]
        if hit and not api.busy:
            time.sleep(0.2); return hit[-1]
        time.sleep(0.05)
    raise AssertionError(f"no {kind} event")

init = api.init()
assert [m["name"] for m in init["models"]] == ["A3s"]
assert api.device()["port"].startswith("COM7")
assert api.flash("oppo-a3s", [], False)["ok"] is False          # can't flash before reading the phone

api.load_firmware(ofp); fw = wait("firmware")
assert fw["code"] == "CPH1803" and fw["storage"] == "emmc"
assert "PrimaryGPT" not in [p["label"] for p in fw["parts"]]

open(MODE, "w").write("good"); events.clear()
api.read_phone("oppo-a3s"); ck = wait("checks")
for i in ck["items"]: print(("OK  " if i["ok"] else "BAD ") + i["msg"])
assert ck["passed"]
assert any("is in this profile" in i["msg"] for i in ck["items"])
assert any("= MSM8953" in i["msg"] for i in ck["items"]), "AC2: chip name next to the raw ID"
assert any("will be saved to this profile" in i["msg"] for i in ck["items"])

events.clear(); api.flash("oppo-a3s", ["persist", "modemst1", "modemst2", "fsg"], False); done = wait("flashed")
assert done["ok"] and done["backup"]
m = app.load_models()[0]
assert m["status"] == "verified" and m["msm_id"] == "0x0460e1" and m["log"][-1]["firmware"].startswith("CPH1803")
print("PASS flash -> model marked verified, SoC ID learned:", m["msm_id"])

# same model profile now rejects a phone with another SoC
events.clear(); api.s.dev = {}; F_dev = app.core.parse_edl_info
app.core.parse_edl_info = lambda t: {**F_dev(t), "msm": 0x09a0e1}
api.read_phone("oppo-a3s"); ck = wait("checks"); app.core.parse_edl_info = F_dev
assert not ck["passed"] and any("SoC ID" in i["msg"] for i in ck["items"] if not i["ok"])
print("PASS learned SoC ID now blocks a different chip")

# firmware for a variant not in the profile is blocked
os.rename(ofp, ofp.replace("CPH1803", "CPH2015")); os.rename(fw_dir := ofp[:-4] + "_extracted",
                                                          fw_dir.replace("CPH1803", "CPH2015"))
events.clear(); api.load_firmware(ofp.replace("CPH1803", "CPH2015")); wait("firmware")
events.clear(); api.read_phone("oppo-a3s"); ck = wait("checks")
assert not ck["passed"] and any("is NOT in" in i["msg"] for i in ck["items"])
print("PASS firmware for another model blocked")

# restore refuses a backup from another phone
bad = os.path.join(DATA, "backups", "deadbeef_20260101_000000"); os.makedirs(bad)
assert api.restore(bad, ["persist"])["ok"] is False
print("PASS cross-phone restore refused")

# add a new model from the bench
r = api.save_model({"brand": "Realme", "name": "C2", "variants": "RMX1941, rmx1945", "chipset": "Helio P22"})
assert r["ok"] and r["id"] == "realme-c2"
assert [x["brand"] for x in r["models"]] == ["Oppo", "Realme"]
assert r["models"][1]["variants"] == ["RMX1941", "RMX1945"] and r["models"][1]["status"] == "testing"
assert api.save_model({"brand": "", "name": "x"})["ok"] is False
print("PASS add model\nALL APP TESTS PASSED")
