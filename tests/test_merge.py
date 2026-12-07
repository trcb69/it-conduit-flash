"""AC16 merge_shipped: adds missing shipped models once, never touches the user's entries, saves only on change.
Also loads a 0.6 models.json through the 0.5.0 _normalize (rollback check, spec section 8)."""
import ast, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = tempfile.mkdtemp()
os.environ["CONDUIT_DATA"] = DATA
sys.path.insert(0, os.path.join(HERE, ".."))
import app, core, core_mtk  # noqa: E402

BUNDLED = os.path.join(HERE, "..", "models.json")
shipped = json.load(open(BUNDLED))["models"]
USER = app.MODELS_PATH
FOUR = {"models": shipped[:4]}


def stamp(): return open(USER, "rb").read(), os.stat(USER).st_mtime_ns


# ---- first run: no user file -> the whole shipped list
assert not os.path.exists(USER)
assert app.merge_shipped(BUNDLED) == len(shipped) == 42
assert {m["id"] for m in app.load_models()} == {m["id"] for m in shipped}
print("PASS first run adds all", len(shipped))

# ---- a user who has 4 and edited one: only the missing ones arrive; the edit survives
json.dump(FOUR, open(USER, "w"))
d = json.load(open(USER)); d["models"][1]["notes"] = "MY BENCH NOTE"; d["models"][1]["status"] = "verified"
json.dump(d, open(USER, "w"))
n = app.merge_shipped(BUNDLED)
assert n == len(shipped) - 4, n
mine = next(m for m in app.load_models() if m["id"] == shipped[1]["id"])
assert mine["notes"] == "MY BENCH NOTE" and mine["status"] == "verified"
print("PASS upgrade adds", n, "and keeps the user's edit")

# ---- runs 2-10 add nothing and leave bytes AND mtime alone
before = stamp()
for i in range(9):
    assert app.merge_shipped(BUNDLED) == 0
assert stamp() == before
print("PASS 9 more runs: 0 added, file bytes and mtime unchanged")

# ---- a model the user deleted comes back only by id absence (documented: merge adds what is missing)
d = json.load(open(USER)); gone = d["models"].pop()["id"]; json.dump(d, open(USER, "w"))
assert app.merge_shipped(BUNDLED) == 1 and gone in {m["id"] for m in app.load_models()}

# ---- corrupt user file -> .bad path, then the shipped models are restored
for f in os.listdir(DATA):
    if f.startswith("models.json"): os.remove(os.path.join(DATA, f))
open(USER, "w").write("{broken")
n = app.merge_shipped(BUNDLED)
assert n == len(shipped) and os.path.isfile(USER + ".bad") and app.MODELS_WARNING
assert len(app.load_models()) == len(shipped)
print("PASS corrupt file goes down the .bad path and the shipped models are restored")

# ---- rollback: a 0.6 models.json through the 0.5.0 _normalize (git show 8808d0d:app.py)
r = subprocess.run(["git", "-C", os.path.join(HERE, ".."), "show", "8808d0d:app.py"], capture_output=True, text=True)
if r.returncode == 0:
    tree = ast.parse(r.stdout)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_normalize")
    ns = {"re": __import__("re"), "core": core, "core_mtk": core_mtk}
    exec(compile(ast.Module([fn], []), "old_app", "exec"), ns)
    for m in json.load(open(USER))["models"]:
        out = ns["_normalize"](dict(m))
        assert out["status"] in ("testing", "untested", "verified") and out["protect"]
    print("PASS 0.6 models.json loads through the 0.5.0 _normalize")
else:
    print("SKIP rollback check (git history not available)")
print("ALL MERGE TESTS PASSED")
