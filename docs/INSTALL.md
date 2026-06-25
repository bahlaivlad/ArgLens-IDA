# Installing ArgLens for IDA

Tested on **IDA Pro 9.0+** with Python 3.

## 1. Find your IDA plugins directory

| OS | Path |
| --- | --- |
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\` |
| macOS | `~/Library/Application Support/Hex-Rays/IDA Pro/plugins/` |
| Linux | `~/.idapro/plugins/` |

If the directory doesn't exist, create it.

## 2. Copy the plugin

From a checkout of this repository:

```sh
# Windows (PowerShell)
$dst = "$env:APPDATA\Hex-Rays\IDA Pro\plugins"
mkdir -Force $dst | Out-Null
Copy-Item arglens.py $dst
Copy-Item -Recurse arglens_core $dst

# macOS / Linux
DST="$HOME/Library/Application Support/Hex-Rays/IDA Pro/plugins"   # macOS
# DST="$HOME/.idapro/plugins"                                       # Linux
mkdir -p "$DST"
cp arglens.py "$DST/"
cp -R arglens_core "$DST/"
```

Final layout:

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

## 3. Restart IDA

When IDA boots, the Output window should print:

```
[ArgLens] loaded 1482 catalog entries, 71 flag groups.
[ArgLens] plugin loaded — Ctrl-Shift-A: analyze, Ctrl-Alt-A: scan file.
```

If you see a `failed to load catalog` warning, the data files weren't
copied alongside `arglens.py`. Verify the `arglens_core/` directory is
in place.

## 4. Use it

| Trigger | Action |
| --- | --- |
| **Ctrl-Shift-A** on a CALL instruction | Comment a unique 100% match, or open the >=90% chooser. |
| **Ctrl-Shift-A** with a range selected | Analyze every call in the selection (silent on ambiguous). |
| **Ctrl-Shift-A** elsewhere in a function | Scan every call in the containing function (silent on ambiguous). |
| **Ctrl-Alt-A** | Scan the whole file. |
| **Edit → Plugins → ArgLens** | Scan the whole file (same as Ctrl-Alt-A). |

Comments are tagged with `ArgLens:`. Re-running the plugin updates a
tagged comment in place; comments you wrote yourself are untouched.

## 5. Updating the catalog

The bundled catalog is a snapshot. To refresh:

```sh
python3 tools/sync-catalog.py
# then re-copy arglens_core/catalog.json + flag_defs.json to your plugins dir
```

For air-gapped machines:

```sh
python3 tools/sync-catalog.py --source /path/to/ArgLens-checkout
```
