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
import ida_funcs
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
    for spec, arg, signature in zip(entry["params"], parsed, entry["signature"]):
        parts.append(scoring.format_arg_decoded(arg, spec, STATE.flag_defs, signature))
    return ", ".join(parts)


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

def action_analyze_here():
    """Manual mode — triggered by Ctrl-Shift-A or the menu.

    Resolution order:
      1. If a range is selected → scan every call in it, comment unique
         100% matches (silent on ambiguous).
      2. If the cursor sits on a CALL → analyze just that call. Unique
         100% match comments straight away, otherwise show the chooser.
      3. If the cursor is anywhere inside a recognised function → scan
         every call in that function, comment unique 100% matches
         (silent on ambiguous). This is the case most users hit when
         they press the hotkey without precisely landing on a call.
      4. Otherwise → tell the user what to do.
    """
    if not STATE.ensure_loaded():
        return

    sel = _selection_range()
    if sel is not None:
        _scan_range(sel[0], sel[1], label=f"selection {sel[0]:X}-{sel[1]:X}")
        return

    ea = idc.here()
    if ea == idc.BADADDR:
        ea = ida_kernwin.get_screen_ea()

    # On a call? Single-call mode with the chooser as fallback.
    if analyzer.mnemonic(ea) == "call":
        _try_apply_single(ea, ambiguous_prompt=True)
        return
    prev = idc.prev_head(ea)
    if prev != idc.BADADDR and analyzer.mnemonic(prev) == "call":
        _try_apply_single(prev, ambiguous_prompt=True)
        return

    # Not on a call — fall back to the containing function.
    func = ida_funcs.get_func(ea)
    if func is not None:
        _scan_range(func.start_ea, func.end_ea,
                    label=f"function {idc.get_func_name(func.start_ea) or hex(func.start_ea)}")
        return

    ida_kernwin.msg("[ArgLens] cursor isn't on a call and isn't inside a recognised "
                    "function. Place it on a CALL, highlight a range, or use Ctrl-Alt-A "
                    "to scan the whole file.\n")


def _scan_range(start_ea: int, end_ea: int, label: str) -> None:
    sites = list(analyzer.iter_call_sites(start_ea, end_ea))
    if not sites:
        ida_kernwin.msg(f"[ArgLens] no call sites in {label}.\n")
        return
    counts, processed, cancelled = _scan_with_progress(sites, label=label)
    status = "cancelled" if cancelled else "complete"
    ida_kernwin.msg(
        f"[ArgLens] {label} {status}: "
        f"{counts['applied']} commented, "
        f"{counts['ambiguous']} ambiguous, "
        f"{counts['none']} no match "
        f"(of {len(sites)} call sites, {processed} processed).\n"
    )


# Show the wait box for any scan that's likely to take more than half a
# second. Below this threshold the dialog flashes and the scan finishes
# faster than the box can render.
PROGRESS_THRESHOLD = 25
# Cost per scoring step is dominated by the 1500-entry catalog walk;
# update + cancellability poll every N sites.
PROGRESS_UPDATE_EVERY = 25


def _scan_with_progress(sites, label: str):
    """Walk `sites`, calling _try_apply_single on each, with an IDA wait
    box that shows progress and allows the user to cancel.

    Returns (counts_dict, processed_count, cancelled_bool).
    """
    counts = {"applied": 0, "ambiguous": 0, "none": 0}
    total = len(sites)
    use_wait = total >= PROGRESS_THRESHOLD
    cancelled = False
    processed = 0

    if use_wait:
        ida_kernwin.show_wait_box(f"ArgLens: scanning {label}…\n0 / {total}")

    try:
        for i, ea in enumerate(sites):
            if use_wait and (i % PROGRESS_UPDATE_EVERY == 0):
                if ida_kernwin.user_cancelled():
                    cancelled = True
                    break
                ida_kernwin.replace_wait_box(
                    f"ArgLens: scanning {label}…\n"
                    f"{i} / {total}  ·  {counts['applied']} commented"
                )
            result = _try_apply_single(ea, ambiguous_prompt=False)
            counts[result] = counts.get(result, 0) + 1
            processed = i + 1
    finally:
        if use_wait:
            ida_kernwin.hide_wait_box()

    return counts, processed, cancelled


def action_scan_file():
    """Auto mode — comment every call site that has a unique 100% match."""
    if not STATE.ensure_loaded():
        return
    started = time.time()

    # Pre-collect call sites so we can show real progress. iter_call_sites
    # is a Heads walk — fast even on large IDBs compared to scoring.
    ida_kernwin.show_wait_box("HIDECANCEL\nArgLens: locating call sites…")
    try:
        sites = list(analyzer.iter_call_sites())
    finally:
        ida_kernwin.hide_wait_box()

    if not sites:
        ida_kernwin.msg("[ArgLens] no call sites visited. "
                        "If this IDB has code outside recognised functions, "
                        "select the range manually and use Ctrl-Shift-A.\n")
        return

    counts, processed, cancelled = _scan_with_progress(
        sites, label="the whole file"
    )
    elapsed = time.time() - started
    status = "cancelled" if cancelled else "complete"
    ida_kernwin.msg(
        f"[ArgLens] scan {status} in {elapsed:.1f}s — "
        f"processed {processed}/{len(sites)} call sites: "
        f"{counts['applied']} commented (unique 100% match), "
        f"{counts['ambiguous']} ambiguous (multiple 100% matches, skipped), "
        f"{counts['none']} no match.\n"
    )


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
        # Edit > Plugins > ArgLens — runs the full-file scan. Users who
        # want the targeted single-call mode press Ctrl-Shift-A on the
        # disassembly view instead.
        action_scan_file()

    def term(self):
        for ctx in STATE.hotkey_ctxs:
            if ctx is not None:
                ida_kernwin.del_hotkey(ctx)
        STATE.hotkey_ctxs = []


def PLUGIN_ENTRY():
    return ArgLensPlugin()
