#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""run_rx_libresdr.py - runs the headless MediumFast RX flowgraph (LibreSDR) and lets you change RX gain and frequency shift live.

  python run_rx_libresdr.py                 start with the values from rx_settings.json (defaults: gain 40, offset 0)
  python run_rx_libresdr.py --gain 50 --offset 0

While it runs, edit rx_settings.json and save - the new values are applied within ~2 seconds, no restart:
  {"gain": 40, "offset": 0}
    gain   = RX gain in dB, 0..73 (higher = more sensitive; too high overloads the receiver)
    offset = Hz added to the receive frequency, to cancel a measured frequency error of the SDR (keep 0 unless you measured one)
Compile first:  grcc Meshtastic_EU_MediumFast_LibreSDR_local.grc   (start_rx_libresdr.bat does this for you)
"""
import argparse, json, os, signal, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from Meshtastic_EU_MediumFast_LibreSDR_local import Meshtastic_EU_MediumFast_LibreSDR_local as TB

SETTINGS = os.path.join(HERE, "rx_settings.json")
LO, HI = 0.0, 73.0

LIMITS = {"gain": (0.0, 73.0), "offset": (-60000.0, 60000.0)}

def read_settings():
    try:
        with open(SETTINGS) as f: raw = json.load(f)
    except FileNotFoundError: return {}
    except ValueError as e:
        print(f'rx_settings.json is not valid JSON ({e}). Example: {{"gain": 40, "offset": 0}}. Keeping the old values.', flush=True); return {}
    except OSError as e:
        print("rx_settings.json not readable:", e, flush=True); return {}
    out = {}
    for k, (lo, hi) in LIMITS.items():
        if k in raw:
            try: out[k] = min(hi, max(lo, float(raw[k])))
            except (TypeError, ValueError): print(f"bad value for {k}: {raw[k]!r}", flush=True)
    return out

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--gain", type=float, help="RX gain in dB (0..73)")
ap.add_argument("--offset", type=float, help="frequency shift in Hz")
ap.add_argument("--verbose", action="store_true", help="show the decoder's own console output and the radio library's U/O marks")
a = ap.parse_args()

cur = {"gain": 40.0, "offset": 0.0}
cur.update(read_settings())
for k in cur:                                           # command line wins over the file at start-up
    v = getattr(a, k)
    if v is not None: cur[k] = min(LIMITS[k][1], max(LIMITS[k][0], v))

tb = TB()
tb.set_rx_gain(cur["gain"]); tb.set_rx_offset(cur["offset"])
def stop(*_):
    tb.stop(); tb.wait(); sys.exit(0)
signal.signal(signal.SIGINT, stop); signal.signal(signal.SIGTERM, stop)

if not a.verbose:
    # The decoder prints a block of hex for every frame it sees (and noise bursts), and the radio library prints U/O marks.
    # Send the C-level stdout/stderr to the null device, keep Python's own messages and errors on the real console.
    sys.stdout.flush(); sys.stderr.flush()
    sys.stdout = os.fdopen(os.dup(1), "w", buffering=1)
    sys.stderr = os.fdopen(os.dup(2), "w", buffering=1)
    nul = os.open(os.devnull, os.O_WRONLY)
    os.dup2(nul, 1); os.dup2(nul, 2)
tb.start()
print(f"RX running: LibreSDR 192.168.3.56 -> MediumFast decoder -> ZMQ tcp://127.0.0.1:20002, gain {cur['gain']:g} dB, offset {cur['offset']:g} Hz (Ctrl+C to stop)", flush=True)
print(f"edit {SETTINGS} to change them while running", flush=True)

mtime = os.path.getmtime(SETTINGS) if os.path.exists(SETTINGS) else 0
while True:
    time.sleep(2)
    try: m = os.path.getmtime(SETTINGS)
    except OSError: continue
    if m == mtime: continue
    mtime = m
    new = read_settings()
    if "gain" in new and new["gain"] != cur["gain"]:
        cur["gain"] = new["gain"]; tb.set_rx_gain(cur["gain"]); print(f"RX gain -> {cur['gain']:g} dB", flush=True)
    if "offset" in new and new["offset"] != cur["offset"]:
        cur["offset"] = new["offset"]; tb.set_rx_offset(cur["offset"]); print(f"RX frequency shift -> {cur['offset']:g} Hz", flush=True)
