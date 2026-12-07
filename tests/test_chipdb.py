"""chipdb: AC1 lookup rule and the bundled data (offline)."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import chipdb  # noqa: E402

for msm, want in ((0x0460e1, "MSM8953"), (0x0460e0, "MSM8953"), (0x0460ff, "MSM8953"), (0x9600e1, "MSM8909"),
                  (0x9600e0, "MSM8909"), (0x7050e1, "MSM8916"), (0x123400, None), (0, None)):
    assert chipdb.qc_name(msm) == want, (hex(msm), chipdb.qc_name(msm))
assert chipdb.qc_vendor(0x0051) == "Oppo/Oneplus" and chipdb.qc_vendor(0xFFFF) is None
assert chipdb.mtk_name(0x766) == "MT6765/MT8768t" and chipdb.mtk_name(0x950) == "MT6891/MT6893"
assert chipdb.mtk_name(0xdead) is None
for f, k in (("chips_qc.json", "msm_id"), ("chips_mtk.json", "chips")):
    d = json.load(open(os.path.join(HERE, "..", "data", f)))
    assert d["source"]["sha"] and d[k]
models = [{"id": "a", "platform": "qualcomm", "msm_id": "0x0460e1", "oem_id": "0x0051"},
          {"id": "b", "platform": "qualcomm", "msm_id": "0x0460e1", "oem_id": "0x2a70"},
          {"id": "c", "platform": "qualcomm", "msm_id": "0x0460e1"},
          {"id": "d", "platform": "mtk", "hwcode": "0x766"}, {"id": "e", "platform": "qualcomm", "msm_id": ""}]
got = [m["id"] for m in chipdb.suggest_models({"platform": "qualcomm", "msm": 0x0460e1, "oem": 0x51}, models)]
assert got == ["a", "c"], got
assert [m["id"] for m in chipdb.suggest_models({"platform": "mtk", "hwcode": 0x766}, models)] == ["d"]
print("ALL CHIPDB TESTS PASSED")
