# MacroSmart FX EA

A single-file desktop trading application that combines a macroeconomic layer with
smart-money (ICT-style) price analysis. It runs on any machine: when the MetaTrader 5
package is not available it falls back to a built-in paper-trading engine, so the app
works on Windows, macOS, and Linux.

> **Risk notice:** This is personal software for research and education. Trading
> foreign exchange carries a high risk of loss. Nothing here is financial advice, and
> the author is not responsible for any losses. Test in paper mode before using real funds.

## Features

- **Analysis engine** — market structure (HH/HL/LH/LL, BOS/CHOCH), liquidity levels,
  regime classification, and ICT concepts (fair-value gaps, order blocks, displacement).
- **Macro layer** — an economic-calendar feed that adjusts signal confidence around news.
- **Two modes** — a deterministic **paper** engine (no broker needed) and a **live** mode
  that connects to MetaTrader 5 on Windows.
- **Secure by design** — no plaintext passwords in the source. Credentials are entered
  once and kept in a local, encrypted vault (`vault.enc`), which is never committed.
- **Stable GUI** — the sign-in screen (PyQt5, with a Tkinter fallback) and the main
  dashboard (Tkinter) run one after another rather than together, which avoids the
  event-loop crashes that come from running two GUI frameworks in one process.

## Requirements

- Python 3.10 or newer
- `pip install cryptography`
- Optional, Windows only, for live trading: `pip install MetaTrader5`

## Run it

```bash
pip install cryptography
python billly.py
```

The app creates its data folder (vault, logs, state) automatically on first run.
On a machine without MetaTrader 5 it starts in paper mode.

## Project layout

| Path | What it is |
| --- | --- |
| `billly.py` | The entire application — one file. |
| `billly.spec` | PyInstaller build spec (used to produce a Windows `.exe`). |

Build artifacts (`dist/`, `build/`) and editor files (`.idea/`) are intentionally **not**
committed; see `.gitignore`. To build a Windows executable yourself:

```bash
pip install pyinstaller
pyinstaller billly.spec
```

## License

Add a license of your choice (for example MIT) if you want others to be able to reuse this.
Until then, all rights are reserved by the author.
