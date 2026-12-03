# tools

Checks and helpers for building the hub. Run them from the repository root.
They need Linux, Python 3 and headless Firefox; work files go in `~/.cache/`.

| Tool | What it does |
| --- | --- |
| [`deck-probe/probe-deck.sh docs <deck path>`](deck-probe/) | Overflow and JavaScript-error probe for a slide deck at the 7 standard sizes (exit 0 when clean). |
| [`page-probe/probe-page.sh docs /path/ ...`](page-probe/) | The same for articles and other plain pages, at 7 widths from 1920 to 320. |
| [`page-probe/shot.sh docs /path/ W H out.png`](page-probe/) | A screenshot (ignores `#hash`). |
| [`page-probe/make-og.sh docs out.png "Title" "Kicker" [STATUS] "Subtitle"`](page-probe/) | A 1200×630 og-image in the hub's theme. |

The RSS feed tools are in [`../scripts/`](../scripts/). These folders are also
linked from `/opt/claude-tooling/` on the author's machine.
