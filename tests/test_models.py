"""AC14: every shipped profile in models.json is well-formed and keeps (at least) the platform protect default."""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import core, core_mtk  # noqa: E402

models = json.load(open(os.path.join(HERE, "..", "models.json"), encoding="utf-8"))["models"]
DEFAULT = {"qualcomm": set(core.PROTECT_CORE + core.PROTECT_EXTRA), "mtk": set(core_mtk.SKIP_DEFAULT_MTK)}
REQUIRED = ("id", "brand", "name", "variants", "chipset", "protect", "status", "platform", "log", "edl_entry")

ids = [m["id"] for m in models]
assert len(ids) == len(set(ids)), "duplicate model ids"
assert len(models) == 54, f"expected Oppo A3s + 53 research profiles, got {len(models)}"
assert ids[0] == "oppo-a3s", "Oppo A3s must stay first"
print("PASS ids unique, A3s first, 54 models")

for m in models:
    mid = m["id"]
    for k in REQUIRED:
        assert k in m, f"{mid}: missing {k}"
    assert m["platform"] in ("qualcomm", "mtk"), f"{mid}: bad platform {m['platform']!r}"
    assert m["status"] in ("testing", "untested", "verified"), f"{mid}: bad status {m['status']!r}"
    for k in ("msm_id", "hwcode", "oem_id"):
        if m.get(k):  # empty = not known yet (the A3s learns its SoC ID from the first phone read)
            assert re.fullmatch(r"0x[0-9a-fA-F]+", str(m[k])), f"{mid}: {k} {m[k]!r} is not hex"
    if m["platform"] == "mtk":
        assert "msm_id" not in m and m.get("hwcode"), f"{mid}: MTK profile needs hwcode and no msm_id"
    missing = DEFAULT[m["platform"]] - set(m["protect"])
    assert not missing, f"{mid}: protect lacks platform default {sorted(missing)}"
    if mid != "oppo-a3s":
        assert m.get("source"), f"{mid}: missing source"
        assert m["status"] == "untested", f"{mid}: research profiles ship as untested"
print("PASS every profile: keys, platform, hex ids, protect >= platform default, status, source")

XIAOMI = ["Redmi A1", "Poco F1", "Redmi 5 Pro", "Redmi 6 Pro", "Redmi 7 Pro", "Redmi 7A", "Redmi 8", "Redmi 8A",
          "Redmi 8A Dual", "Redmi 8A Pro", "Redmi Y2", "Redmi S2"]  # edlclient/Library/Modules/xiaomi.py:42@2ce7cf2
bykey = {m["id"]: m for m in models}
assert ids[-12:] == [re.sub(r"[^a-z0-9]+", "-", f"xiaomi {n}".lower()).strip("-") for n in XIAOMI], "12 Xiaomi last, in order"
for n in XIAOMI:
    m = bykey[re.sub(r"[^a-z0-9]+", "-", f"xiaomi {n}".lower()).strip("-")]
    assert (m["brand"], m["name"], m["platform"], m["status"], m["variants"], m["chipset"], m["msm_id"], m["oem_id"],
            m["storage"], m["log"]) == ("Xiaomi", n, "qualcomm", "untested", [], "", "", "", "", []), n
    assert m["protect"] == core.PROTECT_CORE + core.PROTECT_EXTRA and m["source"].endswith("xiaomi.py:42@2ce7cf2"), n
    assert m["notes"].startswith("Listed in edl's Xiaomi EDL-auth module") and "Tools only in 0.7.0" in m["notes"], n
    assert m["notes"].endswith("and not reachable by edl.") == (n == "Redmi A1"), n
keys = [re.sub(r"\s+", " ", f"{m['brand']} {m['name']}".lower()).removeprefix("xiaomi ") for m in models]
assert len(keys) == len(set(keys)), "two profiles share a brand+name key"
print("PASS 12 Xiaomi profiles from xiaomi.py:42, no duplicate brand+name")

a3s = models[0]
assert a3s["status"] == "testing" and a3s["oem_id"] == "0x0051" and a3s["platform"] == "qualcomm"
print("ALL MODEL TESTS PASSED")
