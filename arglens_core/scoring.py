"""Port of the ArgLens web app's scoring engine. Pure Python, no IDA deps.

Public API:
    parse_argument(text) -> {raw, unknown, value}
    score_api(entry, args, flag_defs) -> {..., score, confidence, evidence}
    rank(catalog, args, flag_defs) -> [scored entries], sorted by score desc

`catalog` is the list of entries loaded from catalog.json.
`flag_defs` is the dict from flag_defs.json (groups loaded with int keys).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------

def parse_number(raw: str) -> Optional[int]:
    if not raw:
        return None
    s = raw.strip().replace("`", "").replace("_", "")
    if not s:
        return None
    if re.match(r"^(unknown|\?|unk)$", s, re.I):
        return None
    if re.match(r"^null$", s, re.I):
        return 0
    s = re.sub(r"^offset\s+", "", s, flags=re.I)
    s = re.sub(r"^large\s+", "", s, flags=re.I)
    s = s.split()[0].rstrip(",")
    try:
        if re.match(r"^-?0x[0-9a-fA-F]+$", s):
            return int(s, 16)
        if re.match(r"^-?[0-9a-fA-F]+h$", s, re.I):
            sign = -1 if s.startswith("-") else 1
            body = s.lstrip("-")[:-1]
            return sign * int(body, 16)
        if re.match(r"^-?\d+$", s):
            return int(s, 10)
    except ValueError:
        return None
    return None


def parse_argument(raw: Any) -> Dict[str, Any]:
    text = "" if raw is None else str(raw).strip()
    if not text or re.match(r"^(unknown|\?|unk)$", text, re.I):
        return {"raw": text or "unknown", "unknown": True, "value": None}
    value = parse_number(text)
    if value is None:
        return {"raw": text, "unknown": True, "value": None}
    # Reject values past 53-bit precision — they're not legitimate
    # handle/flag/access-mask values, and JavaScript-style sentinels can
    # still be expressed as plain -1.
    if abs(value) > (1 << 53) - 1 and value not in (-1,):
        return {"raw": text, "unknown": True, "value": None}
    return {"raw": text, "unknown": False, "value": value}


# --------------------------------------------------------------------------
# Flag decoding helpers
# --------------------------------------------------------------------------

def normalize_constant_value(value: int) -> int:
    return value & 0xFFFFFFFF if value < 0 else value


def flag_result(flag_defs: Dict[str, Dict[int, str]], group: str, value: int) -> Dict[str, Any]:
    defs = flag_defs.get(group)
    if not defs:
        return {"names": [], "remaining": value & 0xFFFFFFFF, "exact": False}
    if value == 0:
        return {"names": [defs[0]] if 0 in defs else [], "remaining": 0, "exact": True}
    norm = normalize_constant_value(value)
    remaining = norm & 0xFFFFFFFF
    names: List[str] = []
    # Try bits from largest down so combinations like ALL_ACCESS get
    # consumed before component flags.
    for bit in sorted((k for k in defs.keys() if k > 0), key=lambda k: (-k & 0xFFFFFFFF, -k)):
        bit_u = bit & 0xFFFFFFFF
        if bit_u > 0 and (remaining & bit_u) == bit_u:
            names.append(defs[bit])
            remaining = remaining & (~bit_u & 0xFFFFFFFF)
    exact = norm == 0 or remaining == 0
    return {"names": names, "remaining": remaining, "exact": exact}


# --------------------------------------------------------------------------
# Per-parameter scoring (port of scoreParam in app.js)
# --------------------------------------------------------------------------

_POINTER_KINDS = {"ptr", "stringptr", "codeptr", "outptr", "handle"}


def score_param(spec: Dict[str, Any], arg: Dict[str, Any], flag_defs: Dict[str, Dict[int, str]]) -> Dict[str, Any]:
    if arg["unknown"]:
        return {"score": 0, "note": "unknown", "compatible": True, "neutral": True}
    if arg["value"] is None:
        return {"score": 0, "note": "unparsed value", "compatible": False}

    value: int = arg["value"]
    # Substitute -1 -> 0xFFFFFFFF on unsigned-typed slots (all-ones sentinel)
    if spec.get("unsigned") and value == -1:
        value = 0xFFFFFFFF
    constant_value = normalize_constant_value(value)

    is_null = value == 0
    is_small = 0 < value < 0x10000
    pointer_shape = _is_pointerish(value)
    exact_good = spec.get("exactGood") or []
    exact = value in exact_good or constant_value in exact_good
    flags_info = flag_result(flag_defs, spec["flags"], value) if spec.get("flags") else {"names": [], "remaining": 0, "exact": False}
    names = flags_info["names"]

    kind = spec.get("kind", "ptr")

    if is_null and not spec.get("nullGood") and not spec.get("zeroGood") and kind in _POINTER_KINDS:
        return {"score": 0, "note": "NULL is not accepted here", "compatible": False}

    if value < 0 and kind in {"ptr", "stringptr", "codeptr", "outptr"}:
        return {"score": 0, "note": "negative immediate is not pointer-shaped", "compatible": False}

    if value < 0 and kind == "handle" and not spec.get("invalidHandleGood"):
        return {"score": 0, "note": "INVALID_HANDLE_VALUE is not accepted here", "compatible": False}

    if kind == "bool" and value not in (0, 1):
        return {"score": 0, "note": "not a BOOL value", "compatible": False}

    if kind == "enum" and spec.get("flags") and not flags_info["exact"] and not exact:
        return {"score": 0, "note": "unsupported enum value", "compatible": False}

    if kind == "flags" and spec.get("flags") and value != 0:
        if not names and not exact:
            return {"score": 0, "note": "unsupported flag value", "compatible": False}
        if flags_info["remaining"] and not exact and not spec.get("allowUnknownBits"):
            return {"score": 0, "note": "unsupported flag bits", "compatible": False}

    if kind == "size" and value == 0 and not spec.get("zeroGood"):
        return {"score": 0, "note": "zero size is not accepted here", "compatible": False}

    if kind == "size" and value < 0:
        return {"score": 0, "note": "negative size is not accepted here", "compatible": False}

    if spec.get("nonNegative") and value < 0:
        return {"score": 0, "note": "negative value is not accepted here", "compatible": False}

    if spec.get("unsigned") and value < 0:
        return {"score": 0, "note": "negative value is not accepted on an unsigned type", "compatible": False}

    score = 0
    notes: List[str] = []

    if spec.get("nullGood") and is_null:
        score += 18
        notes.append("NULL accepted")
    elif is_null:
        if spec.get("zeroGood") or kind in {"integer", "flags", "bool"}:
            score += 8
            notes.append("zero plausible")

    if exact:
        score += 34
        notes.append(" | ".join(names[:3]) if names else "known constant")
    elif names:
        score += 30 if kind == "enum" else 24
        notes.append(" | ".join(names[:3]))

    if kind == "bool":
        score += 18 if value in (0, 1) else -16
        notes.append("boolean shape" if value in (0, 1) else "not boolean-shaped")

    if kind == "size":
        if is_small or pointer_shape:
            score += 12
        if value > 0:
            notes.append("size-like")

    if kind in {"ptr", "stringptr", "codeptr", "outptr", "handle"}:
        if pointer_shape:
            score += 10 if kind == "handle" else 16
            if kind == "stringptr":
                notes.append("string pointer shape")
            elif kind == "codeptr":
                notes.append("code pointer shape")
            else:
                notes.append("pointer shape")
        elif is_small and not is_null:
            if kind == "handle":
                score += 4
                notes.append("small handle-like value")
            else:
                return {"score": 0, "note": "small value is not pointer-shaped", "compatible": False}

    if kind == "flags" and not names and not exact:
        if is_small or value > 0x10000:
            score += 4
        notes.append("flag-mask value")

    if kind == "enum" and not names:
        score += 5 if is_small else -8
        notes.append("small enum-like value" if is_small else "large enum value")

    if kind == "integer":
        score += 7
        notes.append("integer")

    if not notes:
        notes.append("compatible")
    return {"score": score, "note": ", ".join(notes), "compatible": True}


def _is_pointerish(value: int) -> bool:
    if value <= 0:
        return False
    if value < 0x10000:
        return False
    return True


# --------------------------------------------------------------------------
# Per-parameter ceiling (used by max-score normalization)
# --------------------------------------------------------------------------

def _max_score_for_param(spec: Dict[str, Any]) -> int:
    k = spec.get("kind")
    if k == "flags":
        if spec.get("exactGood"):
            return 34
        return 24 if spec.get("flags") else 4
    if k == "enum":
        return 34 if spec.get("exactGood") else 30
    if k == "bool":
        return 18
    if k in {"ptr", "stringptr", "codeptr", "outptr"}:
        return 18 if spec.get("nullGood") else 16
    if k == "handle":
        return 18 if spec.get("nullGood") else 10
    if k == "size":
        return 12
    if k == "integer":
        return 7
    return 10


# --------------------------------------------------------------------------
# Whole-API scoring
# --------------------------------------------------------------------------

def score_api(entry: Dict[str, Any], args: List[Dict[str, Any]], flag_defs: Dict[str, Dict[int, str]]) -> Optional[Dict[str, Any]]:
    params = entry.get("params") or []
    if len(params) != len(args):
        return None

    base = 44
    score = base
    max_score = base
    evidence = []
    for i, spec in enumerate(params):
        result = score_param(spec, args[i], flag_defs)
        if not result["compatible"]:
            return None
        score += result["score"]
        if not result.get("neutral"):
            max_score += _max_score_for_param(spec)
        evidence.append({
            "index": i + 1,
            "signature": entry["signature"][i],
            "arg": args[i],
            "kind": spec.get("kind"),
            "note": result["note"],
            "score": result["score"],
            "neutral": result.get("neutral", False),
        })

    if entry["name"] == "VirtualAlloc" and len(args) == 4:
        if args[0]["value"] == 0:
            score += 10; max_score += 10
        elif not args[0]["unknown"]:
            max_score += 10
        if args[2]["value"] == 0x3000:
            score += 18; max_score += 18
        elif not args[2]["unknown"]:
            max_score += 18
        if args[3]["value"] == 0x40:
            score += 20; max_score += 20
        elif not args[3]["unknown"]:
            max_score += 20

    if entry.get("system"):
        score += 2
        max_score += 2

    percent = round((score / max_score) * 100)
    clamped = max(0, min(100, percent))
    confidence = "Strong" if clamped >= 85 else "Possible" if clamped >= 60 else "Loose"
    out = dict(entry)
    out.update({"score": clamped, "confidence": confidence, "evidence": evidence})
    return out


def rank(catalog: Iterable[Dict[str, Any]], args: List[Dict[str, Any]], flag_defs: Dict[str, Dict[int, str]]) -> List[Dict[str, Any]]:
    out = []
    for entry in catalog:
        scored = score_api(entry, args, flag_defs)
        if scored is None:
            continue
        out.append(scored)
    out.sort(key=lambda e: (-e["score"], e["name"]))
    return out


# --------------------------------------------------------------------------
# Catalog loading helpers
# --------------------------------------------------------------------------

import json
import os


def load_data(plugin_dir: str) -> tuple[list, Dict[str, Dict[int, str]]]:
    """Load catalog.json and flag_defs.json from `plugin_dir`."""
    catalog_path = os.path.join(plugin_dir, "catalog.json")
    flag_defs_path = os.path.join(plugin_dir, "flag_defs.json")
    with open(catalog_path, "r", encoding="utf-8") as f:
        catalog = json.load(f)
    with open(flag_defs_path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    flag_defs: Dict[str, Dict[int, str]] = {}
    for group, entries in raw.items():
        flag_defs[group] = {int(k): v for k, v in entries.items()}
    return catalog, flag_defs


# --------------------------------------------------------------------------
# Decoded value formatter (used in IDA comments)
# --------------------------------------------------------------------------

def format_arg_decoded(arg: Dict[str, Any], spec: Dict[str, Any], flag_defs: Dict[str, Dict[int, str]]) -> str:
    """Render a human-friendly form of an argument value, decoding flag names
    when the spec is bound to a FLAG_DEFS group."""
    if arg.get("unknown"):
        return "?"
    value = arg["value"]
    if value is None:
        return "?"
    if spec.get("unsigned") and value == -1:
        value = 0xFFFFFFFF

    if spec.get("flags"):
        result = flag_result(flag_defs, spec["flags"], value)
        if result["names"]:
            return " | ".join(result["names"][:4])
    if value == 0:
        if spec.get("kind") in _POINTER_KINDS:
            return "NULL"
        if spec.get("kind") == "bool":
            return "FALSE"
        return "0"
    if value == 1 and spec.get("kind") == "bool":
        return "TRUE"
    if value < 0:
        return str(value)
    return f"0x{value:X}" if value > 9 else str(value)
