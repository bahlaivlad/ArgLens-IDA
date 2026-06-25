"""ArgLens IDA plugin entry point.

Two features:

* Edit > Plugins > ArgLens (or hotkey Ctrl+Shift+A) on a CALL instruction
  runs single-site analysis. If exactly one entry from the catalog scores
  100% for the harvested arguments, the call line gets a comment naming
  that API. Otherwise, a chooser lists every >=90% candidate and lets you
  pick one (its name gets added as a comment).

* Edit > Plugins > ArgLens — Scan File (or hotkey Ctrl+Alt+A) walks every
  CALL in every executable segment and comments the line whenever there's
  a unique 100% match. Silent on ambiguous calls.

Install: copy this file together with the arglens_core/ directory into
your IDA plugins directory. See INSTALL.md.
"""

from __future__ import annotations

import os
import sys
import time

import ida_idaapi
import ida_kernwin
import idc

# Make our package importable when IDA loads us from the plugins directory.
PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

from arglens_core import analyzer, scoring, ui


COMMENT_PREFIX = "ArgLens:"
COMMENT_MARKER = " // [ArgLens]"

AUTO_HOTKEY = "Ctrl-Shift-A"
SCAN_HOTKEY = "Ctrl-Alt-A"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

class _State:
    def __init__(self):
        self.catalog = None
        self.flag_defs = None
        self.hotkey_ctxs = []

    def ensure_loaded(self) -> bool:
        if self.catalog is not None:
            return True
        try:
            self.catalog, self.flag_defs = scoring.load_data(os.path.join(PLUGIN_DIR, "arglens_core"))
        except Exception as e:
            ida_kernwin.warning(f"ArgLens: failed to load catalog ({e}).\n"
                                 f"Run tools/sync-catalog.py to refresh the data files.")
            return False
        ida_kernwin.msg(f"[ArgLens] loaded {len(self.catalog)} catalog entries, "
                        f"{len(self.flag_defs)} flag groups.\n")
        return True


STATE = _State()


def comment_call(call_ea: int, api_name: str, decoded_args: str = "") -> None:
    """Set/replace the line comment on a call instruction."""
    existing = idc.get_cmt(call_ea, 0) or ""
    payload = f"{COMMENT_PREFIX} {api_name}"
    if decoded_args:
        payload += f"({decoded_args})"
    if existing:
        if COMMENT_PREFIX in existing:
            # Replace our previous comment in-place
            lines = [line for line in existing.splitlines() if COMMENT_PREFIX not in line]
            lines.append(payload)
            new_cmt = "\n".join(lines).strip()
        else:
            new_cmt = existing + "\n" + payload
    else:
        new_cmt = payload
    idc.set_cmt(call_ea, new_cmt, 0)


def args_for_call(call_ea: int):
    """Returns (parsed_args, raw_args, expected_count) for a call site.
    `expected_count` is None when we couldn't infer it (we'll just rank
    against every arity)."""
    raw = analyzer.collect_call_args(call_ea)
    parsed = [scoring.parse_argument(s) for s in raw]
    return parsed, raw, len(parsed)


def rank_for_call(call_ea: int):
    parsed, raw, count = args_for_call(call_ea)
    if not parsed:
        return [], parsed, raw
    ranked = scoring.rank(STATE.catalog, parsed, STATE.flag_defs)
    return ranked, parsed, raw


def decoded_args_string(entry, parsed):
    """Format the call args (with flag-name decoding) for use in a comment."""
    parts = []
    for spec, arg in zip(entry["params"], parsed):
        parts.append(scoring.format_arg_decoded(arg, spec, STATE.flag_defs))
    return ", ".join(parts)


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

def action_analyze_here():
    """Manual single-site mode. Triggered by the hotkey or menu action."""
    if not STATE.ensure_loaded():
        return
    ea = idc.here()
    # Selection support: if the user has highlighted a range, scan each
    # call inside it instead of (or in addition to) the current EA.
    sel = _selection_range()
    if sel is not None:
        sites = list(analyzer.iter_call_sites(sel[0], sel[1]))
        if not sites:
            ida_kernwin.msg(f"[ArgLens] no call in selection {sel[0]:X}-{sel[1]:X}.\n")
            return
        applied = 0
        skipped = 0
        for site in sites:
            result = _try_apply_single(site, ambiguous_prompt=False)
            if result == "applied":
                applied += 1
            else:
                skipped += 1
        ida_kernwin.msg(f"[ArgLens] selection: {applied} commented, {skipped} skipped (ambiguous or no match).\n")
        return

    # Single call site at cursor
    if analyzer.mnemonic(ea) != "call":
        # Try the previous instruction if the cursor sits on a fall-through line
        prev = idc.prev_head(ea)
        if analyzer.mnemonic(prev) == "call":
            ea = prev
        else:
            ida_kernwin.msg("[ArgLens] cursor is not on a call. Place it on a CALL instruction.\n")
            return

    _try_apply_single(ea, ambiguous_prompt=True)


def action_scan_file():
    """Auto mode — comment every call site that has a unique 100% match."""
    if not STATE.ensure_loaded():
        return
    started = time.time()
    counts = {"applied": 0, "ambiguous": 0, "none": 0}
    total = 0
    for ea in analyzer.iter_call_sites():
        total += 1
        result = _try_apply_single(ea, ambiguous_prompt=False)
        counts[result] = counts.get(result, 0) + 1
    elapsed = time.time() - started
    ida_kernwin.msg(
        f"[ArgLens] scan complete in {elapsed:.1f}s — "
        f"visited {total} call sites: "
        f"{counts['applied']} commented (unique 100% match), "
        f"{counts['ambiguous']} ambiguous (multiple 100% matches, skipped), "
        f"{counts['none']} no match.\n"
    )
    if total == 0:
        ida_kernwin.msg("[ArgLens] warning: no call sites visited. "
                        "If this IDB has code outside recognised functions, "
                        "select the range manually and use Ctrl-Shift-A.\n")


def _try_apply_single(call_ea: int, ambiguous_prompt: bool) -> str:
    """Returns 'applied', 'ambiguous', or 'none'."""
    ranked, parsed, raw = rank_for_call(call_ea)
    if not parsed:
        return "none"
    # Look for a single unique 100% match (no other 100% entry).
    perfect = [r for r in ranked if r["score"] >= 100]
    if len(perfect) == 1:
        entry = perfect[0]
        comment_call(call_ea, entry["name"], decoded_args_string(entry, parsed))
        return "applied"

    if not ambiguous_prompt:
        return "ambiguous" if perfect else "none"

    # User-triggered: show >=90% chooser
    candidates = [r for r in ranked if r["score"] >= 90]
    if not candidates:
        # Fall back to the top 10 so the user has something to look at.
        candidates = ranked[:10]
        if not candidates:
            ida_kernwin.msg(f"[ArgLens] 0x{call_ea:X}: no compatible APIs ({len(raw)} args: {raw}).\n")
            return "none"
        ida_kernwin.msg(f"[ArgLens] 0x{call_ea:X}: no >=90% match; showing top {len(candidates)}.\n")

    picked = ui.pick_candidate(candidates, call_ea)
    if picked is None:
        return "ambiguous"
    comment_call(call_ea, picked["name"], decoded_args_string(picked, parsed))
    return "applied"


def _selection_range():
    """Returns (start_ea, end_ea) for the current selection in the disassembly
    view, or None if nothing is selected."""
    sel = ida_kernwin.read_range_selection(None)
    if not sel or not sel[0]:
        return None
    _, start, end = sel
    if start == idc.BADADDR or end == idc.BADADDR or start == end:
        return None
    return (start, end)


# --------------------------------------------------------------------------
# Plugin shell
# --------------------------------------------------------------------------

class ArgLensPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Identify Windows API calls from observed argument values"
    help = ("ArgLens for IDA. Ctrl-Shift-A = analyze cursor / selection. "
            "Ctrl-Alt-A = scan whole file.")
    wanted_name = "ArgLens"
    wanted_hotkey = ""  # Hotkeys registered manually so we can have two of them

    def init(self):
        STATE.hotkey_ctxs = [
            ida_kernwin.add_hotkey(AUTO_HOTKEY, action_analyze_here),
            ida_kernwin.add_hotkey(SCAN_HOTKEY, action_scan_file),
        ]
        ida_kernwin.msg(f"[ArgLens] plugin loaded — {AUTO_HOTKEY}: analyze, "
                        f"{SCAN_HOTKEY}: scan file.\n")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        # Menu entry — same as the analyze-here hotkey.
        action_analyze_here()

    def term(self):
        for ctx in STATE.hotkey_ctxs:
            if ctx is not None:
                ida_kernwin.del_hotkey(ctx)
        STATE.hotkey_ctxs = []


def PLUGIN_ENTRY():
    return ArgLensPlugin()
