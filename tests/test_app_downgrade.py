"""v0.7 downgrade check - app bridge level (ticks, per-Read validity, report, History). Offline, fake edl."""
import glob, json, os, shutil, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_downgrade as D  # noqa: E402  (sets CONDUIT_DATA / SAFEOFP_EDL and builds the fake engine; runs no tests)

json.dump({"models": [m for m in json.load(open(os.path.join(HERE, "..", "models.json")))["models"]
                      if m["id"] == "oppo-a3s"]}, open(os.path.join(D.DATA, "models.json"), "w"))
import app  # noqa: E402
import core  # noqa: E402
import reports  # noqa: E402

events = []


class Win:
    def evaluate_js(self, js):
        events.extend(json.loads(js[len("window.onEvents("):-1]))


api = app.Api(); api._window = Win()
MODEL = "oppo-a3s"


def wait(kind, t=30):
    end = time.time() + t
    while time.time() < end:
        hit = [d for k, d in events if k == kind]
        if hit and not api.busy:
            time.sleep(0.2); return hit[-1]
        time.sleep(0.05)
    raise AssertionError(f"no {kind} event")


def setup(name, phone_boot, fw_boot, **kw):
    """Fake phone whose boot slots are phone_boot, firmware boot fw_boot (vbmeta equal on both sides)."""
    heads = {"boot_a": phone_boot, "boot_b": phone_boot, "vbmeta_a": D.GOOD_V, "vbmeta_b": D.GOOD_V}
    s, _ = D.qc_case(name, heads, fw_boot, D.GOOD_V, **kw)
    events.clear()
    api.load_firmware(s.ofp, MODEL); wait("firmware")


def read(**kw):
    events.clear()
    r = api.read_phone(MODEL, **kw); assert r["ok"], r
    return wait("checks")


def ticks():
    setup("t1", D.boot(2, 2024, 2), D.boot(2, 2023, 11))          # phone patch newer than the firmware
    ck = read(arb_risk=True)
    assert ck["passed"] is False and any(i["msg"].startswith("DOWNGRADE:") and not i["ok"] for i in ck["items"]), ck
    assert api.s.opts["arb_risk"] is True and api.s.opts["downgrade_risk"] is False   # distinct keys
    ck = read(downgrade_risk=True)
    assert ck["passed"] is True, ck["items"]
    dg = [i for i in ck["items"] if i["msg"].startswith("DOWNGRADE:")][0]
    assert dg["ok"] and dg["warn"] and dg["msg"].endswith("risk accepted by you"), dg
    assert api.s.downgrade["accepted"] is True and api.s.opts["arb_risk"] is False
    # ARB unknown (not a legacy chip, no arbextract) and no downgrade: the downgrade tick does not clear the ARB block
    setup("t2", D.boot(2, 2024, 2), D.boot(2, 2024, 2), sbl="xbl_config")
    ck = read(downgrade_risk=True)
    assert ck["passed"] is False and any(i["msg"].startswith("ARB: NOT CHECKED") and not i["ok"] for i in ck["items"]), ck
    ck = read(arb_risk=True)
    assert ck["passed"] is True, ck["items"]
    assert [i for i in ck["items"] if i["msg"].startswith("Downgrade check:")][0]["warn"] is False
    # the pre-existing "WARNING:" firmware-files line is amber too (spec N3)
    os.remove(glob.glob(os.path.join(D.T, "CPH1803EX_t2_extracted", "boot_a.img"))[0])
    ck = read(arb_risk=True)
    assert any(i["msg"].startswith("WARNING: firmware files missing") and i["warn"] and i["ok"] for i in ck["items"]), ck
    print("PASS separate ticks (AC12)")


def per_read():
    setup("t3", D.boot(2, 2024, 2), D.boot(2, 2023, 11))
    assert read(downgrade_risk=True)["passed"] is True
    assert read()["passed"] is False, "the tick is valid for one Read only"
    # N2: a Read that raises before the downgrade step must not leave 'accepted' behind
    assert read(downgrade_risk=True)["passed"] is True and api.s.downgrade["accepted"] is True
    real = core.parse_gpt
    core.parse_gpt = lambda t: (_ for _ in ()).throw(RuntimeError("boom"))
    try:
        events.clear(); api.read_phone(MODEL, downgrade_risk=True); wait("error")
    finally:
        core.parse_gpt = real
    assert api.s.downgrade == {"state": "error", "line": "", "accepted": False}, api.s.downgrade
    assert api.passed is False
    print("PASS per Read (AC13)")


def newest_report():
    return max(glob.glob(os.path.join(app.REPORTS_DIR, "*flash*.html")), key=os.path.getmtime)


def report():
    core.detect_edl_ports = lambda: ["COM7"]
    # accepted downgrade -> flash -> report
    setup("t4", D.boot(2, 2024, 2), D.boot(2, 2023, 11))
    assert read(downgrade_risk=True)["passed"]
    events.clear(); assert api.flash(MODEL, ["persist", "modemst1", "modemst2", "fsg"], False)["ok"]
    assert wait("flashed")["ok"]
    html = open(newest_report()).read()
    i_status, i_dg = html.index("<p class='s ok'>OK</p>"), html.index("<p class='dg'>DOWNGRADE: firmware patch ")
    assert html[i_status:].startswith("<p class='s ok'>OK</p><p class='dg'>"), "dg right after the status line"
    assert "<th>downgrade_risk_accepted</th><td>yes</td>" in html and "<th>downgrade</th><td>DOWNGRADE:" in html
    # green Read -> no
    setup("t5", D.boot(2, 2024, 2), D.boot(2, 2024, 2))
    assert read()["passed"]
    events.clear(); api.flash(MODEL, [], False); wait("flashed")
    html = open(newest_report()).read()
    assert "<th>downgrade_risk_accepted</th><td>no</td>" in html and "<p class='dg'>Downgrade check: firmware patch" in html
    # flash-exception path carries the same two keys
    setup("t6", D.boot(2, 2024, 2), D.boot(2, 2023, 11))
    assert read(downgrade_risk=True)["passed"]
    core.detect_edl_ports = lambda: ["COM7", "COM8"]          # reconfirm refuses: two phones
    events.clear(); api.flash(MODEL, [], False); wait("error")
    html = open(newest_report()).read()
    assert "<p class='s bad'>FAILED</p>" in html and "<th>downgrade_risk_accepted</th><td>yes</td>" in html, html[:900]
    core.detect_edl_ports = lambda: ["COM7"]
    print("PASS report (AC14)")


def history():
    old = app.REPORTS_DIR
    app.REPORTS_DIR = tempfile.mkdtemp()
    try:
        line = "DOWNGRADE: firmware patch 2023-11 is older than phone 2024-02 - blocked: tick 'I accept <it>' & go"
        reports.write_report({"ok": False, "action": "flash", "error": "x", "downgrade": line}, {"serial": "a"}, app.REPORTS_DIR)
        reports.write_report({"ok": True, "action": "dump"}, {"serial": "b"}, app.REPORTS_DIR)
        reports.write_report({"ok": True, "action": "flash", "downgrade": ""}, {"serial": "c"}, app.REPORTS_DIR)
        rows = {r["name"].split("_")[2]: r for r in api.history()}
        assert rows["a"]["downgrade"] == line, rows["a"]
        assert rows["b"]["downgrade"] is None and rows["c"]["downgrade"] is None, rows
        assert "&lt;it&gt;" in open(rows["a"]["path"]).read(), "report text is HTML-escaped"
    finally:
        app.REPORTS_DIR = old
    print("PASS history (AC15)")


if __name__ == "__main__":
    ticks(); per_read(); report(); history()
    print("ALL APP DOWNGRADE TESTS PASSED")
