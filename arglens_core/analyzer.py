"""IDA-side disassembly walker. Given a call site, gather the argument
values that fed into it.

Two calling conventions are handled:

* x86 cdecl/stdcall — args are pushed RIGHT-TO-LEFT before the CALL.
  We walk back, collect `push` instructions until the running balance of
  push/pop+esp adjustments tells us we've gone past the call's args
  (currently: until we hit another call, a function entry, or
  ~24 instructions back), reverse them.
* x64 Microsoft ABI — first four args are in rcx, rdx, r8, r9; subsequent
  args spill onto the stack at [rsp+0x20], [rsp+0x28], ...
  We walk back, recording the last write to each register / stack slot
  before the call.

Output is a list of strings — one per argument, in the source-code order
(arg 0 first). Use scoring.parse_argument() on each string.

This module is imported by the IDA plugin at runtime. It depends on the
`ida_*` / `idc` / `idautils` modules; when imported outside IDA it will
fail at import, which is what you want.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import idc
import idaapi
import idautils
import ida_bytes
import ida_funcs
import ida_ua
import ida_name
import ida_segment


# Window of instructions we look back from a CALL while harvesting args.
MAX_LOOKBACK = 32

# x64 Microsoft ABI integer-argument registers (in argN order). Listed as
# the 64-bit canonical name; the lookup tolerates the 32-bit aliases.
X64_ARG_REGS = ["rcx", "rdx", "r8", "r9"]

# 32-bit aliases that mean "wrote to argN register"
X64_REG_ALIASES = {
    "rcx": {"rcx", "ecx", "cx", "cl"},
    "rdx": {"rdx", "edx", "dx", "dl"},
    "r8": {"r8", "r8d", "r8w", "r8b"},
    "r9": {"r9", "r9d", "r9w", "r9b"},
}


# --------------------------------------------------------------------------
# Architecture detection
# --------------------------------------------------------------------------

def is_x64() -> bool:
    return idaapi.get_inf_structure().is_64bit() if hasattr(idaapi, "get_inf_structure") else idaapi.inf_is_64bit()


# --------------------------------------------------------------------------
# Operand rendering helpers
# --------------------------------------------------------------------------

def operand_text(ea: int, n: int) -> str:
    """A printable form of operand n at ea. Strips formatting bytes IDA
    sometimes leaves in print_operand output."""
    t = idc.print_operand(ea, n) or ""
    # IDA may decorate with color codes; we want the raw text.
    return idaapi.tag_remove(t).strip()


def operand_value(ea: int, n: int) -> Optional[int]:
    """Returns the immediate or memory address of operand n, or None."""
    op_type = idc.get_operand_type(ea, n)
    val = idc.get_operand_value(ea, n)
    if op_type in (idc.o_imm, idc.o_mem, idc.o_far, idc.o_near):
        return val if val is not None else None
    return None


def imm_or_text(ea: int, n: int, address_of: bool = False) -> str:
    """Returns a string suitable for parse_argument(): a numeric literal
    when the value is known, otherwise the raw IDA operand text (which
    parses as unknown).

    `address_of` is set for `lea`: it loads the operand's address, not the
    memory at it, so a direct memory operand (`lea rcx, aKernel32Dll`,
    `lea rcx, cs:140000000h`) resolves to that address. For mov / push a
    direct memory operand is a load from memory, whose value we can't
    know statically, so it stays unknown.
    """
    op_type = idc.get_operand_type(ea, n)
    if op_type == idc.o_imm:
        v = idc.get_operand_value(ea, n)
        return _format_imm(v)
    if op_type in (idc.o_mem, idc.o_far, idc.o_near):
        if not address_of:
            return "unknown"
        v = idc.get_operand_value(ea, n)
        if v is None or v == idaapi.BADADDR:
            return "unknown"
        return _format_imm(v)
    return operand_text(ea, n)


def _format_imm(v: int) -> str:
    if v is None:
        return "?"
    if v == 0:
        return "0"
    if v < 0:
        return str(v)
    if v < 16:
        return str(v)
    return f"0x{v:X}"


# --------------------------------------------------------------------------
# Architecture-agnostic walking
# --------------------------------------------------------------------------

def prev_heads(ea: int, limit: int = MAX_LOOKBACK):
    """Iterate up to `limit` previous instructions starting at ea (excluded).
    Stops at a non-code head, a function-boundary discontinuity, or after
    `limit` instructions."""
    cur = ea
    func = ida_funcs.get_func(ea)
    seen = 0
    while seen < limit:
        prev = idc.prev_head(cur)
        if prev == idaapi.BADADDR or prev < 0:
            return
        if func is not None and prev < func.start_ea:
            return
        flags = ida_bytes.get_flags(prev)
        if not ida_bytes.is_code(flags):
            return
        yield prev
        cur = prev
        seen += 1


def mnemonic(ea: int) -> str:
    return (idc.print_insn_mnem(ea) or "").lower()


# --------------------------------------------------------------------------
# x86 argument harvest (push-sequence)
# --------------------------------------------------------------------------

def collect_x86_args(call_ea: int) -> List[str]:
    """Walks back from a call, collects the values pushed onto the stack.
    Returns args in source order (arg 0 first)."""
    pushes: List[str] = []
    for ea in prev_heads(call_ea):
        m = mnemonic(ea)
        if m == "push":
            pushes.append(imm_or_text(ea, 0))
            continue
        if m == "call":
            # We've crossed an earlier call: any pushes before it belong to
            # that call, not ours. Stop here.
            break
        if m in {"ret", "retn", "leave"}:
            break
        # Some compilers use `mov [esp+N], imm` to set args. Capture them.
        if m == "mov" and _is_stack_dst(ea):
            # We'll account for this in a second pass below — for now
            # ignore so the order isn't disrupted.
            continue
        # Stops on instructions that obviously perturb the stack pointer in
        # ways we can't follow.
        if m in {"sub", "add"} and idc.print_operand(ea, 0).lower() == "esp":
            break
    # Stack push order is LAST push = arg 0. Pushes list is already in
    # walk-back order (most-recent first), so it IS arg-0-first. No reverse.
    return pushes


def _is_stack_dst(ea: int) -> bool:
    op0 = (idc.print_operand(ea, 0) or "").lower()
    return op0.startswith("[esp") or op0.startswith("[ebp")


# --------------------------------------------------------------------------
# x64 argument harvest (registers + stack slots)
# --------------------------------------------------------------------------

def collect_x64_args(call_ea: int) -> List[str]:
    """Walks back from a call, finds the most-recent writes to rcx/rdx/r8/r9
    and to stack slots [rsp+0x20], [rsp+0x28], etc."""
    reg_args: Dict[str, str] = {}     # canonical reg name -> value text
    stack_args: Dict[int, str] = {}   # rsp offset -> value text

    for ea in prev_heads(call_ea):
        m = mnemonic(ea)
        if m == "call":
            break
        if m in {"ret", "retn", "leave"}:
            break

        if m in {"mov", "lea"}:
            dst = (idc.print_operand(ea, 0) or "").lower().strip()
            is_lea = m == "lea"
            canon = _canon_x64_reg(dst)
            if canon and canon in X64_ARG_REGS and canon not in reg_args:
                reg_args[canon] = imm_or_text(ea, 1, address_of=is_lea)
                continue
            # Stack slot: `mov [rsp+0x20], imm`
            offset = _parse_rsp_offset(dst)
            if offset is not None and offset >= 0x20 and offset not in stack_args:
                stack_args[offset] = imm_or_text(ea, 1, address_of=is_lea)
                continue

        if m == "xor":
            dst = (idc.print_operand(ea, 0) or "").lower().strip()
            src = (idc.print_operand(ea, 1) or "").lower().strip()
            if dst == src:
                canon = _canon_x64_reg(dst)
                if canon and canon in X64_ARG_REGS and canon not in reg_args:
                    reg_args[canon] = "0"

    args: List[str] = []
    for reg in X64_ARG_REGS:
        args.append(reg_args.get(reg, "unknown"))
    for offset in sorted(stack_args.keys()):
        args.append(stack_args[offset])
    # Trim trailing "unknown" entries
    while args and args[-1] == "unknown":
        args.pop()
    return args


def _canon_x64_reg(op: str) -> Optional[str]:
    op = op.strip().lower()
    for canon, aliases in X64_REG_ALIASES.items():
        if op in aliases:
            return canon
    return None


def _parse_rsp_offset(op: str) -> Optional[int]:
    op = op.strip().lower().replace(" ", "")
    if not op.startswith("[rsp"):
        return None
    inside = op.strip("[]")
    if "+" in inside:
        _, off = inside.split("+", 1)
        try:
            if off.endswith("h"):
                return int(off[:-1], 16)
            if off.startswith("0x"):
                return int(off, 16)
            return int(off, 0)
        except ValueError:
            return None
    return 0


# --------------------------------------------------------------------------
# Dispatcher
# --------------------------------------------------------------------------

def collect_call_args(call_ea: int) -> List[str]:
    if is_x64():
        return collect_x64_args(call_ea)
    return collect_x86_args(call_ea)


# --------------------------------------------------------------------------
# Call-site discovery
# --------------------------------------------------------------------------

def iter_call_sites(start_ea: Optional[int] = None, end_ea: Optional[int] = None):
    """Yields the EA of every `call` instruction in the IDB.

    When called without bounds, walks every defined function (this catches
    code even if the segment's permission flags aren't set — some older or
    hand-built IDBs leave `seg.perm` at 0, which would have skipped the
    segment under a SEGPERM_EXEC-filtered scan). Falls back to a flat
    segment walk for code that lives outside any recognised function.
    """
    if start_ea is not None and end_ea is not None:
        for ea in idautils.Heads(start_ea, end_ea):
            if mnemonic(ea) == "call":
                yield ea
        return

    seen: set = set()

    # 1) Calls inside every recognised function. This is the fast path and
    #    covers the vast majority of code.
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        for ea in idautils.Heads(func.start_ea, func.end_ea):
            if mnemonic(ea) == "call":
                seen.add(ea)
                yield ea

    # 2) Anything in a code segment that wasn't already yielded. Catches
    #    inline-asm fragments, orphan instructions, and IDBs where the
    #    segment perm bits aren't set.
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg is None:
            continue
        if seg.type != ida_segment.SEG_CODE and not (seg.perm & ida_segment.SEGPERM_EXEC):
            continue
        for ea in idautils.Heads(seg.start_ea, seg.end_ea):
            if ea in seen:
                continue
            if mnemonic(ea) == "call":
                yield ea


def call_target_name(call_ea: int) -> Optional[str]:
    """If the call targets a known import / named function, return its name.
    Returns None for indirect / unresolved calls."""
    op_type = idc.get_operand_type(call_ea, 0)
    if op_type in (idc.o_near, idc.o_far, idc.o_mem):
        tgt = idc.get_operand_value(call_ea, 0)
        if tgt is None or tgt == idaapi.BADADDR:
            return None
        nm = ida_name.get_name(tgt) or idc.get_func_name(tgt)
        if not nm:
            return None
        # IDA names are often `_Foo@N`, `__imp_Foo`, `Foo`, etc. Normalize.
        return _strip_decorations(nm)
    return None


def _strip_decorations(name: str) -> str:
    n = name
    for pfx in ("__imp_", "_imp_", "__imp__", "_"):
        if n.startswith(pfx):
            n = n[len(pfx):]
            break
    # Drop trailing `@NN` argument-size suffix used by stdcall on x86
    if "@" in n:
        n = n.split("@", 1)[0]
    return n
