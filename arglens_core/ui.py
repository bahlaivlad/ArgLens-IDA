"""ida_kernwin.Choose subclass for picking among >=90% candidate matches.

Returns the index of the chosen entry, or None if cancelled.
"""

from __future__ import annotations

from typing import List, Optional, Dict, Any

import ida_kernwin


class CandidateChooser(ida_kernwin.Choose):
    def __init__(self, candidates: List[Dict[str, Any]], call_ea: int):
        super().__init__(
            f"ArgLens — candidates for 0x{call_ea:X}",
            [
                ["Score",    8 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["API",      30 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Module",   12 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Prototype", 80 | ida_kernwin.Choose.CHCOL_PLAIN],
            ],
            flags=ida_kernwin.Choose.CH_MODAL,
        )
        self._candidates = candidates
        self.items = [self._row(c) for c in candidates]
        self.icon = 41  # i = "info" icon

    @staticmethod
    def _row(c: Dict[str, Any]) -> List[str]:
        return [
            f"{c['score']}%",
            c["name"],
            c.get("module", ""),
            "(" + ", ".join(c["signature"]) + ")",
        ]

    def OnGetSize(self) -> int:
        return len(self.items)

    def OnGetLine(self, n: int) -> List[str]:
        return self.items[n]


def pick_candidate(candidates: List[Dict[str, Any]], call_ea: int) -> Optional[Dict[str, Any]]:
    chooser = CandidateChooser(candidates, call_ea)
    idx = chooser.Show(modal=True)
    if idx < 0:
        return None
    return candidates[idx]
