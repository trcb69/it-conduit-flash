"""AC22: the README erase rules list exactly what the engine enforces."""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import core, core_mtk  # noqa: E402

text = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
sec = text[text.index("## Erase rules"):]
sec = sec[:sec.index("\n## ", 5)]

allow = re.search(r"allow-list is exactly: (.*?)\. A slot suffix", sec).group(1)
assert set(re.findall(r"`([^`]+)`", allow)) == set(core.ERASE_ALLOWED), allow

never = re.search(r"Never-erasable labels: (.*)", sec).group(1)
want = core.NEVER_ERASE_LITERAL | core.BOOT_CHAIN | core.PROTECT_ALL | set(core_mtk.PROTECT_MTK) | core.GPT_LABELS
assert re.findall(r"`([^`]+)`", never) == sorted(want), "README never-erasable list is out of date"
assert f"`{core.UNIQUE_RE.pattern}`" in sec, "README is missing the UNIQUE_RE pattern"
print("ALL README SYNC TESTS PASSED")
