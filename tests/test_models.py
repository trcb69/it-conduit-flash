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
assert len(models) == 42, f"expected Oppo A3s + 41 research profiles, got {len(models)}"
assert ids[0] == "oppo-a3s", "Oppo A3s must stay first"
print("PASS ids unique, A3s first, 42 models")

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

a3s = models[0]
assert a3s["status"] == "testing" and a3s["oem_id"] == "0x0051" and a3s["platform"] == "qualcomm"
print("ALL MODEL TESTS PASSED")
