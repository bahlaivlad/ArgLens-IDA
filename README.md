# ArgLens for IDA Pro

> An IDA Pro 9+ plugin that identifies Windows API calls from observed
> argument values and comments the disassembly with the call name.

ArgLens for IDA ports the scoring engine from the
[ArgLens web app](https://github.com/bahlaivlad/ArgLens) into a native
IDA plugin. It walks back from each `call` instruction, harvests the
arguments fed to it (push sequence on x86, `rcx`/`rdx`/`r8`/`r9` + stack
slots on x64), ranks every entry in its bundled 1500-entry catalog
against those arguments, and acts on the result.

## Features

- **Auto-scan the whole file.** Walks every `call` in every executable
  segment. When there's a *single* candidate scoring 100% match, the
  call line gets a comment naming the API. Ambiguous calls are left
  alone — no guessing.
- **Analyze the call at the cursor.** Place the cursor on a `call`
  instruction, press **Ctrl-Shift-A**, and:
  - If there's a unique 100% match → the call line is commented.
  - Otherwise → a chooser dialog lists every candidate above 90% with
    its prototype and score; pick one and the comment is added.
- **Analyze a selection.** Highlight a range of disassembly, press
  Ctrl-Shift-A — every call inside it is analyzed and commented when a
  unique 100% match exists. (Ambiguous calls are silently skipped in
  selection mode.)
- **Decoded argument values in comments.** `0x40` becomes
  `PAGE_EXECUTE_READWRITE`, `0x3000` becomes `MEM_COMMIT | MEM_RESERVE`,
  `-1` becomes `INFINITE` on a wait param, etc.
- **Re-runnable, idempotent.** Each comment carries an `ArgLens:` prefix.
  Re-running the plugin replaces stale ArgLens comments in place without
  touching any other comments you've made.

## Hotkeys

| Trigger | Action |
| --- | --- |
| **Ctrl-Shift-A** | Analyze the call at the cursor (or every call in the selection / containing function). |
| **Ctrl-Alt-A** | Scan the whole file. |
| **Edit → Plugins → ArgLens** | Scan the whole file (same as Ctrl-Alt-A). |

## Install

1. Locate your IDA plugins directory. By platform:
   - **Windows:** `%APPDATA%\Hex-Rays\IDA Pro\plugins\`
   - **macOS:** `~/Library/Application Support/Hex-Rays/IDA Pro/plugins/`
   - **Linux:** `~/.idapro/plugins/`
2. Copy `arglens.py` **and** the `arglens_core/` directory into that
   plugins directory. So the final layout is:
   ```
   plugins/
   ├── arglens.py
   └── arglens_core/
       ├── __init__.py
       ├── analyzer.py
       ├── catalog.json
       ├── flag_defs.json
       ├── scoring.py
       └── ui.py
   ```
3. Restart IDA. You should see `[ArgLens] plugin loaded` in the output
   window on startup.

That's the whole install. There's no native code, no dependencies
besides what IDA already ships (Python 3 + IDAPython). Tested on IDA
Pro 9.0.

## Updating the catalog

The bundled `catalog.json` and `flag_defs.json` are snapshots of the
upstream [ArgLens](https://bahlaivlad.github.io/ArgLens/) repo. To
refresh them in place:

```sh
python3 tools/sync-catalog.py
```

That pulls the latest catalog + FLAG_DEFS from the GitHub Pages site
and rewrites the two data files. For air-gapped machines, you can also
point the script at a local checkout of the upstream repo:

```sh
python3 tools/sync-catalog.py --source /path/to/ArgLens
```

## How the scoring works (TL;DR)

Each catalog entry declares the *kind* of value each parameter accepts —
`handle`, `flags`, `size`, `stringptr`, `bool`, `enum`, etc. The engine
performs a strict compatibility check (a negative immediate where a
pointer is expected, an unknown flag bit set, etc.) and only then awards
per-parameter points (NULL accepted, exact constant match, pointer-shape,
…). Unknown arguments are neutral — they neither lift nor lower the
percentage.

For details and a worked example, see
[docs/CATALOG.md](https://github.com/bahlaivlad/ArgLens/blob/main/docs/CATALOG.md)
in the main ArgLens repo.

## Limitations

- **Heuristic argument recovery.** The analyzer reads up to 32
  instructions back from each `call`. Anything farther — values
  computed inside a loop, set in another function, etc. — is treated
  as `unknown` and contributes nothing to the ranking.
- **Indirect calls.** Calls through `[ebp+var]` / `[rsp+N]` get the
  same treatment as direct calls — we still rank by argument shape.
  The plugin doesn't try to resolve the call target.
- **No re-analysis when you change something.** ArgLens reads what's
  in the IDB at the moment you invoke it. If you rename a variable or
  fix a stack pointer, re-run.

## License

MIT. See [LICENSE](LICENSE).
