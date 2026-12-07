"""IT-Conduit Flash - job report writer (pure function, no engine access).

  write_report(result: dict, context: dict, out_dir: str) -> str
      result  = a tool result dict (core.tool_result shape); context = model, firmware, chip, serial, app version.
      Writes out_dir/<stamp>_<serial>_<action>.html (self-contained, every value HTML-escaped) and returns its path.
      The status is exactly OK (only when result["ok"] is True) or FAILED.
"""
from __future__ import annotations

import datetime
import html
import os
import re


def _safe(s) -> str:
    return re.sub(r"[^\w.\-]", "_", str(s or "x"))[:40]


def _rows(d: dict) -> str:
    return "".join(f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>" for k, v in d.items())


def write_report(result: dict, context: dict, out_dir: str) -> str:
    ok = result.get("ok") is True
    status = "OK" if ok else "FAILED"
    labels = result.get("labels") or {}
    lines = result.get("lines") or []
    dg = f"<p class='dg'>{html.escape(str(result['downgrade']))}</p>" if result.get("downgrade") else ""
    body = (f"<h1>IT-Conduit Flash job report</h1><p class='s {'ok' if ok else 'bad'}'>{status}</p>{dg}"
            f"<h2>Context</h2><table>{_rows(context)}</table>"
            f"<h2>Result</h2><table>{_rows({k: v for k, v in result.items() if k not in ('labels', 'lines', 'ok')})}</table>"
            f"<h2>Partitions</h2><table>{_rows(labels)}</table>"
            f"<h2>Lines</h2><pre>{html.escape(chr(10).join(str(l) for l in lines))}</pre>")
    doc = ("<!doctype html><html><head><meta charset='utf-8'><title>Job report</title><style>"
           "body{font:14px sans-serif;background:#0B0B0C;color:#EDEBE8;padding:20px}th{text-align:left;padding-right:12px}"
           ".s{font-size:28px;font-weight:700}.ok{color:#3ecf6e}.bad{color:#FF3B0F}</style></head><body>"
           f"{body}</body></html>")
    os.makedirs(out_dir, exist_ok=True)
    base = f"{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{_safe(context.get('serial'))}_{_safe(result.get('action'))}"
    path, n = os.path.join(out_dir, base + ".html"), 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(out_dir, f"{base}_{n}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path
