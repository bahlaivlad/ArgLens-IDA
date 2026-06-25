#!/usr/bin/env python3
"""Pull catalog.json and FLAG_DEFS from the upstream ArgLens repo and write
them next to the plugin module.

The plugin is shipped with a snapshot of both files; this script lets you
refresh them when the upstream catalog grows. Run from the repo root:

    python3 tools/sync-catalog.py [--source path/to/ArgLens]

If --source is omitted, the script fetches from the GitHub Pages site
(https://bahlaivlad.github.io/ArgLens/) over HTTPS.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

PLUGIN_DATA = Path(__file__).resolve().parent.parent / "arglens_core"
DEFAULT_HOST = "https://bahlaivlad.github.io/ArgLens"

CATALOG_URL = "{base}/catalog.json"
APP_JS_URL = "{base}/app.js"


def read_text(source: str) -> tuple[str, str]:
    """Returns (catalog_json_text, app_js_text)."""
    if source.startswith("http://") or source.startswith("https://"):
        catalog = urllib.request.urlopen(CATALOG_URL.format(base=source.rstrip("/"))).read().decode("utf-8")
        app_js = urllib.request.urlopen(APP_JS_URL.format(base=source.rstrip("/"))).read().decode("utf-8")
        return catalog, app_js
    # Local path
    base = Path(source)
    return (base / "catalog.json").read_text(), (base / "app.js").read_text()


def extract_flag_defs(app_js: str) -> dict[str, dict[int, str]]:
    """Parse the `const FLAG_DEFS = { ... }` literal out of app.js.

    We don't try to be a full JS parser — we just walk balanced braces
    starting from the `FLAG_DEFS = {` token and then evaluate each top-level
    group with a tolerant regex pass.
    """
    start = app_js.find("const FLAG_DEFS = {")
    if start < 0:
        raise SystemExit("FLAG_DEFS not found in app.js")
    open_idx = app_js.index("{", start)
    depth = 0
    close_idx = -1
    for i in range(open_idx, len(app_js)):
        ch = app_js[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                close_idx = i
                break
    if close_idx < 0:
        raise SystemExit("FLAG_DEFS: unbalanced braces")
    block = app_js[open_idx + 1: close_idx]

    # Split top-level groups: each is `<name>: { ... },`
    groups: dict[str, dict[int, str]] = {}
    pos = 0
    while pos < len(block):
        # Skip whitespace + commas
        while pos < len(block) and block[pos] in " \n\r\t,":
            pos += 1
        m = re.match(r"([A-Za-z_]\w*)\s*:\s*\{", block[pos:])
        if not m:
            break
        name = m.group(1)
        group_open = pos + m.end() - 1
        d = 0
        group_close = -1
        for j in range(group_open, len(block)):
            if block[j] == "{":
                d += 1
            elif block[j] == "}":
                d -= 1
                if d == 0:
                    group_close = j
                    break
        if group_close < 0:
            raise SystemExit(f"FLAG_DEFS.{name}: unbalanced braces")
        body = block[group_open + 1: group_close]
        groups[name] = parse_group_body(body)
        pos = group_close + 1

    return groups


def parse_group_body(body: str) -> dict[int, str]:
    """Parse `0x1: "FOO", 0x2: "BAR"` into {1: "FOO", 2: "BAR"}."""
    result: dict[int, str] = {}
    for m in re.finditer(r"(0x[0-9a-fA-F]+|\d+)\s*:\s*\"([^\"\n]+)\"", body):
        key_raw, val = m.group(1), m.group(2)
        key = int(key_raw, 16) if key_raw.lower().startswith("0x") else int(key_raw, 10)
        result[key] = val
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default=DEFAULT_HOST,
                    help="ArgLens repo root URL or local path (default: %(default)s)")
    args = ap.parse_args()

    catalog_text, app_js_text = read_text(args.source)
    catalog = json.loads(catalog_text)
    flag_defs = extract_flag_defs(app_js_text)

    PLUGIN_DATA.mkdir(parents=True, exist_ok=True)
    (PLUGIN_DATA / "catalog.json").write_text(json.dumps(catalog, indent=2) + "\n")
    (PLUGIN_DATA / "flag_defs.json").write_text(
        # Keep keys as strings since JSON object keys must be strings; loader
        # converts back to int.
        json.dumps({g: {str(k): v for k, v in d.items()} for g, d in flag_defs.items()}, indent=2) + "\n"
    )
    print(f"Wrote catalog.json: {len(catalog)} entries.")
    print(f"Wrote flag_defs.json: {len(flag_defs)} groups, {sum(len(d) for d in flag_defs.values())} constants.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
