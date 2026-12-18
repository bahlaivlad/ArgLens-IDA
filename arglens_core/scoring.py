"""Port of the ArgLens web app's scoring engine. Pure Python, no IDA deps.

Public API:
    parse_argument(text) -> {raw, unknown, value[, typeGroup]}
    score_api(entry, args, flag_defs) -> {..., score, confidence, evidence}
    rank(catalog, args, flag_defs) -> [scored entries], sorted by score desc

`catalog` is the list of entries loaded from catalog.json.
`flag_defs` is the dict from flag_defs.json (groups loaded with int keys).
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Iterable, List, Optional


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------

def _sign_extended_32(s: str) -> Optional[int]:
    """x64 code loads negative 32-bit constants sign-extended to 64 bits:
    `mov rcx, 0FFFFFFFF80000002h` is HKEY_LOCAL_MACHINE, `0FFFFFFFFFFFFFFFFh`
    is -1. Read them as the 32-bit negative they stand for (as app.js does)."""
    if re.match(r"^0x[0-9a-fA-F]+$", s):
        hexdigits = s[2:]
    elif re.match(r"^[0-9a-fA-F]+h$", s, re.I):
        hexdigits = s[:-1]
    else:
        return None
    hexdigits = hexdigits.lstrip("0")
    if len(hexdigits) != 16 or not re.match(r"^ffffffff[89a-f]", hexdigits, re.I):
        return None
    return int(hexdigits[8:], 16) - 0x100000000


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
    sign_extended = _sign_extended_32(s)
    if sign_extended is not None:
        return sign_extended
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


# --------------------------------------------------------------------------
# Type groups (port of TYPE_GROUPS in app.js)
#
# An argument can be described by what it is rather than by its value:
# "string", "LPWSTR", "char *", "HANDLE", ... parse to a group id, and a
# candidate is kept only when its parameter's declared C type is in that
# group.
# --------------------------------------------------------------------------

TYPE_GROUPS: List[Dict[str, Any]] = [
    {
        "id": "string", "label": "String", "weight": 24,
        "aliases": re.compile(r"^(?:str(?:ing)?|text|(?:const\s+)?(?:LPC?[TW]?STR|PC?[TW]?STR|PC?Z?W?SZ|LPC?W?CH|PC?W?CH|BSTR|LPC?OLESTR|PC?UNICODE_STRING|UNICODE_STRING|PC?ANSI_STRING|ANSI_STRING|POEM_STRING|(?:unsigned\s+)?(?:char|wchar_t|WCHAR|CHAR|TCHAR|OLECHAR)\s*\*))$", re.I),
    },
    {
        "id": "callback", "label": "Callback", "weight": 24,
        "aliases": re.compile(r"^(?:callback|cb|code|func(?:tion)?|fn|proc|routine|FARPROC|LP\w*ROUTINE|P\w*CALLBACK\w*)$", re.I),
    },
    {
        "id": "handle", "label": "Handle", "weight": 18,
        # Case-sensitive so "hex" or "hi" are not read as an H* handle type.
        "aliases": re.compile(r"^(?:[Hh]andle|H[A-Z][A-Z0-9_]*|[Ss]ocket|SOCKET|SC_HANDLE)$"),
    },
    {
        "id": "pointer", "label": "Pointer", "weight": 12,
        "aliases": re.compile(r"^(?:ptr|pointer|addr(?:ess)?|buf(?:fer)?|out|(?:const\s+)?void\s*\*|L?PC?VOID|L?PBYTE|BYTE\s*\*)$", re.I),
    },
    {
        "id": "bool", "label": "BOOL", "weight": 18,
        "aliases": re.compile(r"^(?:bool(?:ean)?)$", re.I),
    },
    {
        "id": "flags", "label": "Flags / enum", "weight": 18,
        "aliases": re.compile(r"^(?:flags?|enum|mask|ACCESS_MASK|REGSAM)$", re.I),
    },
    {
        "id": "number", "label": "Number", "weight": 8,
        "aliases": re.compile(r"^(?:num(?:ber)?|int(?:eger)?|DWORD(?:64)?|ULONG(?:64|_PTR)?|U?INT(?:32|64)?|U?LONG|WORD|SIZE_T|size(?:_t)?|len(?:gth)?|count)$", re.I),
    },
]

TYPE_GROUP_BY_ID: Dict[str, Dict[str, Any]] = {g["id"]: g for g in TYPE_GROUPS}


def parse_type_group(text: str) -> Optional[str]:
    s = re.sub(r"\s+", " ", text.strip())
    for group in TYPE_GROUPS:
        if group["id"] == s.lower() or group["aliases"].match(s):
            return group["id"]
    return None


# Which type groups a catalog parameter belongs to, read from its declared
# C type (the catalog's `kind` is a scoring hint and is noisy for this).
_STRING_TYPE_RE = re.compile(r"^(?:LPC?[TW]?STR|PC?[TW]?STR|PC?Z?W?SZ|LPC?W?CH|PC?W?CH|PC?[WT]?CHAR|BSTR|LPC?OLESTR|PC?UNICODE_STRING|PC?ANSI_STRING|POEM_STRING|PC?STRING|(?:unsigned )?(?:char|wchar_t|WCHAR|CHAR|TCHAR|OLECHAR) \*)$")
_CALLBACK_TYPE_RE = re.compile(r"(?:ROUTINE\d*|CALLBACK[A-Z]?\d*|PROC[AW]?|HANDLER|FARPROC)$")
_ENUM_TYPE_RE = re.compile(r"(?:CLASS|_POLICY|_LEVELS?|_OPS|_TYPE|_FORMAT|_ACCESSOR|_MODE|_USE)$")
_HANDLE_TYPE_RE = re.compile(r"^(?:HANDLE|H[A-Z][A-Z0-9_]*|SOCKET|SC_HANDLE|\w+_HANDLE|PTP_(?:POOL|TIMER|WORK|WAIT|IO|CLEANUP_GROUP|CALLBACK_INSTANCE))$")
# P-prefixed names ending like an enum (PADMINISTRATOR_POWER_POLICY) are
# pointers, except the real enums that merely start with P.
_P_PREFIXED_POINTER_RE = re.compile(r"^L?P(?!ROCESS|OWER_|RIORITY)[A-Z]")


def split_signature_param(signature: str) -> tuple[str, str]:
    """`"LPCWSTR lpName"` -> (`"LPCWSTR"`, `"lpName"`)."""
    parts = re.sub(r"\s+", " ", signature).strip().split(" ")
    name = parts.pop().lstrip("*") if parts else ""
    return (" ".join(parts) or signature.strip(), name)


_C_BASE_TYPES = {"char", "short", "int", "long", "unsigned", "signed", "float", "double",
                 "void", "size_t", "wchar_t", "u_short", "u_long", "u_int"}


def normalized_param_type(signature: str) -> str:
    parts = re.sub(r"\s+", " ", signature).strip().split(" ")
    name = parts.pop() if parts else ""
    stars = re.match(r"^\*+", name)
    # Drop SAL annotations (_Frees_ptr_opt_, __drv_aliasesMem).
    t = " ".join(p for p in parts if not re.match(r"^_\w*_$|^__drv_\w+$", p))
    t = re.sub(r"\b(?:const|CONST|volatile)\b", "", t)
    t = re.sub(r"\s*\[\]", " *", t)
    t = re.sub(r"\s+", " ", t).strip()
    # Macro placeholders ("type arg", "h arg") carry no C type: let the
    # catalog's kind decide.
    if re.match(r"^[a-z]\w*$", t) and t not in _C_BASE_TYPES:
        t = ""
    if stars:
        t = f"{t} {stars.group(0)}"
    t = re.sub(r"\s*\*", " *", t).replace("* *", "**")
    return t.strip()


def param_type_groups(spec: Dict[str, Any], signature: str) -> set:
    t = normalized_param_type(signature or "")
    kind = spec.get("kind")
    groups: set = set()
    has_star = "*" in t
    is_string = bool(_STRING_TYPE_RE.match(t)) or (kind == "stringptr" and not has_star)
    is_callback = kind == "codeptr" or (not has_star and bool(_CALLBACK_TYPE_RE.search(t)))
    is_enum_type = (not has_star and bool(_ENUM_TYPE_RE.search(t))
                    and not _P_PREFIXED_POINTER_RE.match(t))
    is_handle = (not has_star and not is_enum_type
                 and (bool(_HANDLE_TYPE_RE.match(t)) or kind == "handle"))
    is_pointer = (is_string or is_callback or has_star
                  or (not is_handle and not is_enum_type and bool(re.match(r"^L?P[A-Z0-9_]", t)))
                  or (not t and kind in {"ptr", "stringptr", "codeptr", "outptr"}))

    if is_string:
        groups.add("string")
    if is_callback:
        groups.add("callback")
    if is_handle:
        groups.add("handle")
    if is_pointer:
        groups.add("pointer")
    if not is_pointer and not is_handle:
        groups.add("number")
        if kind == "bool" or re.match(r"^BOOL(?:EAN)?$", t):
            groups.add("bool")
        if (kind in {"flags", "enum"} or is_enum_type
                or re.match(r"^(?:ACCESS_MASK|REGSAM|SECURITY_INFORMATION)$", t)):
            groups.add("flags")
    return groups


def catalog_param_type(entry: Dict[str, Any], index: int) -> str:
    cached = entry.get("_paramTypes")
    if cached is None:
        cached = [normalized_param_type(sig) for sig in entry["signature"]]
        entry["_paramTypes"] = cached
    return cached[index]


def catalog_param_groups(entry: Dict[str, Any], index: int) -> set:
    cached = entry.get("_paramGroups")
    if cached is None:
        cached = [param_type_groups(spec, entry["signature"][i])
                  for i, spec in enumerate(entry.get("params") or [])]
        entry["_paramGroups"] = cached
    return cached[index]


def score_type_group(entry: Dict[str, Any], index: int, arg: Dict[str, Any]) -> Dict[str, Any]:
    group = TYPE_GROUP_BY_ID[arg["typeGroup"]]
    param_type = split_signature_param(entry["signature"][index])[0]
    if arg["typeGroup"] not in catalog_param_groups(entry, index):
        return {"score": 0, "note": f"{param_type} is not a {group['label'].lower()}", "compatible": False}
    return {
        "score": group["weight"],
        "maxScore": group["weight"],
        "note": f"{group['label'].lower()} type ({param_type})",
        "compatible": True,
    }


def parse_argument(raw: Any) -> Dict[str, Any]:
    text = "" if raw is None else str(raw).strip()
    if not text or re.match(r"^(unknown|\?|unk)$", text, re.I):
        return {"raw": text or "unknown", "unknown": True, "value": None}
    value = parse_number(text)
    if value is None:
        type_group = parse_type_group(text)
        if type_group:
            return {"raw": text, "unknown": False, "value": None, "typeGroup": type_group}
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
    """Port of flagResult in app.js — keep the two identical.

    `exact` means the value is itself a listed constant. Otherwise `names`
    are the listed masks fully contained in the (32-bit) value and
    `remaining` is the bits none of them cover."""
    defs = flag_defs.get(group)
    if not defs or value is None:
        return {"names": [], "remaining": (value or 0) & 0xFFFFFFFF, "exact": False}
    norm = normalize_constant_value(value)
    if norm in defs:
        return {"names": [defs[norm]], "remaining": 0, "exact": True}
    original = norm & 0xFFFFFFFF
    remaining = original
    names: List[str] = []
    for bit in sorted((k for k in defs.keys() if k > 0), reverse=True):
        bit_u = bit & 0xFFFFFFFF
        if (original & bit_u) == bit_u:
            names.append(defs[bit])
            remaining &= ~bit_u & 0xFFFFFFFF
    return {"names": names, "remaining": remaining, "exact": False}


# --------------------------------------------------------------------------
# Per-parameter scoring (port of scoreParam in app.js)
# --------------------------------------------------------------------------

_POINTER_KINDS = {"ptr", "stringptr", "codeptr", "outptr", "handle"}


# Predefined registry root keys (winreg.h). x64 code passes them
# sign-extended (0xFFFFFFFF80000002), which parse_number reads as negative.
PREDEFINED_HKEYS: Dict[int, str] = {
    0x80000000: "HKEY_CLASSES_ROOT",
    0x80000001: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
    0x80000004: "HKEY_PERFORMANCE_DATA",
    0x80000005: "HKEY_CURRENT_CONFIG",
    0x80000006: "HKEY_DYN_DATA",
    0x80000007: "HKEY_CURRENT_USER_LOCAL_SETTINGS",
    0x80000050: "HKEY_PERFORMANCE_TEXT",
    0x80000060: "HKEY_PERFORMANCE_NLSTEXT",
}


def predefined_hkey_name(value: Optional[int]) -> Optional[str]:
    if value is None or value == 0:
        return None
    key = value & 0xFFFFFFFF if -0x80000000 <= value < 0 else value
    return PREDEFINED_HKEYS.get(key)


def _score_by_param_type(param_type: str, value: int) -> Optional[Dict[str, Any]]:
    """Rules that depend on the parameter's declared C type rather than its
    catalog kind. Returns a full score_param result, or None to fall through."""
    if param_type == "HKEY" and value != 0:
        name = predefined_hkey_name(value)
        if name:
            return {"score": 24, "maxScore": 24, "note": name, "compatible": True}
        # Anything else must be a key handle from RegOpenKeyEx/RegCreateKeyEx:
        # a small positive handle value, never an address like 0x140000000.
        if value < 0 or value >= 0x80000000:
            return {"score": 0, "note": "not a predefined key or an opened key handle", "compatible": False}
    if param_type in ("HMODULE", "HINSTANCE") and value > 0 and value % 0x10000 == 0:
        # Modules load at 64 KB-aligned bases (0x400000, 0x140000000, ...).
        return {"score": 10, "maxScore": 10, "note": "module base address", "compatible": True}
    return None


def score_param(spec: Dict[str, Any], arg: Dict[str, Any], flag_defs: Dict[str, Dict[int, str]],
                param_type: str = "") -> Dict[str, Any]:
    if arg["unknown"]:
        return {"score": 0, "note": "unknown", "compatible": True, "neutral": True}
    if arg["value"] is None:
        return {"score": 0, "note": "unparsed value", "compatible": False}

    typed = _score_by_param_type(param_type, arg["value"])
    if typed:
        return typed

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
    """User-mode address ranges: 32-bit user space (64 KB .. 2 GB) and x64
    user space above 4 GB (image bases at 0x140000000, heaps, stacks). The
    0x80000000..0xFFFFFFFF band is left out: there a value is far more often
    a constant (GENERIC_READ, INFINITE, predefined HKEYs) than an address.
    Keep in sync with isPointerish in ArgLens's app.js."""
    return 0x10000 <= value < 0x80000000 or 0x100000000 <= value <= 0x7FFFFFFFFFFF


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
        if args[i].get("typeGroup"):
            result = score_type_group(entry, i, args[i])
        else:
            result = score_param(spec, args[i], flag_defs, catalog_param_type(entry, i))
        if not result["compatible"]:
            return None
        score += result["score"]
        if not result.get("neutral"):
            max_score += result.get("maxScore", _max_score_for_param(spec))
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
        elif args[0]["value"] is not None:
            max_score += 10
        if args[2]["value"] == 0x3000:
            score += 18; max_score += 18
        elif args[2]["value"] is not None:
            max_score += 18
        if args[3]["value"] == 0x40:
            score += 20; max_score += 20
        elif args[3]["value"] is not None:
            max_score += 20

    if entry.get("system"):
        score += 2
        max_score += 2

    # Math.round semantics (half up), not Python's round-half-to-even, so
    # scores match the web app exactly.
    percent = math.floor((score / max_score) * 100 + 0.5)
    clamped = max(0, min(100, percent))
    confidence = "Strong" if clamped >= 85 else "Possible" if clamped >= 60 else "Loose"
    out = {k: v for k, v in entry.items() if k not in ("_paramGroups", "_paramTypes")}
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

def format_arg_decoded(arg: Dict[str, Any], spec: Dict[str, Any], flag_defs: Dict[str, Dict[int, str]],
                       signature: str = "") -> str:
    """Render a human-friendly form of an argument value, decoding flag names
    when the spec is bound to a FLAG_DEFS group and predefined registry keys
    on HKEY parameters."""
    if arg.get("unknown"):
        return "?"
    if arg.get("typeGroup"):
        return arg["typeGroup"]
    value = arg["value"]
    if value is None:
        return "?"
    if signature and normalized_param_type(signature) == "HKEY":
        name = predefined_hkey_name(value)
        if name:
            return name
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
