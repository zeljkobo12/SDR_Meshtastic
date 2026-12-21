#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""run_tx_libresdr.py - runs the headless MediumFast TX flowgraph (LibreSDR) and lets you change gain / frequency shift live.

  python run_tx_libresdr.py                       start with the values in tx_settings.json (or the defaults)
  python run_tx_libresdr.py --atten 40 --offset 14000

While it runs, edit tx_settings.json and save - the new values are applied within ~2 seconds, no restart:
  {"atten": 40, "offset": 14000, "min_atten": 0}
    min_atten = safety floor: the attenuation can never go below this, whatever you type (use it with a power amplifier!)
    atten  = TX attenuation in dB, 0 = maximum power, 89.75 = minimum (default 60)
    offset = frequency shift in Hz, to correct a measured frequency error (+14000 is needed on this LibreSDR for TX; the RX needs 0)
"""
import argparse, json, os, signal, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from EU_MediumFast_TX_LibreSDR_headless import EU_MediumFast_TX_LibreSDR_headless as TB

SETTINGS = os.path.join(HERE, "tx_settings.json")
LIMITS = {"atten": (0.0, 89.75), "offset": (-60000.0, 60000.0)}
MIN_ATTEN = 0.0                                         # safety floor, set by "min_atten" in the file or --min-atten

def clamp_atten(v): return min(LIMITS["atten"][1], max(MIN_ATTEN, v))

def read_settings():
    try:
        with open(SETTINGS) as f: s = json.load(f)
    except FileNotFoundError: return {}
    except ValueError as e:
        print(f"tx_settings.json is not valid JSON ({e}). Use plain numbers and a comma between the two entries, e.g. "
              '{"atten": 40, "offset": 14000} - no spaces or separators inside numbers. Keeping the old values.', flush=True); return {}
    except OSError as e:
        print("tx_settings.json not readable:", e, flush=True); return {}
    global MIN_ATTEN
    out = {}
    if "min_atten" in s:
        try: MIN_ATTEN = min(LIMITS["atten"][1], max(0.0, float(s["min_atten"])))
        except (TypeError, ValueError): print(f"bad value for min_atten: {s['min_atten']!r}", flush=True)
    for k, (lo, hi) in LIMITS.items():
        if k in s:
            try: out[k] = clamp_atten(float(s[k])) if k == "atten" else min(hi, max(lo, float(s[k])))
            except (TypeError, ValueError): print(f"bad value for {k}: {s[k]!r}", flush=True)
    return out

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--atten", type=float, help="TX attenuation in dB (0 = max power)")
ap.add_argument("--offset", type=float, help="frequency shift in Hz")
ap.add_argument("--min-atten", type=float, help="safety floor for the attenuation in dB (protects a power amplifier)")
ap.add_argument("--verbose", action="store_true", help="show the radio library's own messages (the idle 'U' underflow marks)")
a = ap.parse_args()

cur = {"atten": 60.0, "offset": 14000.0}
cur.update(read_settings())
if a.min_atten is not None: MIN_ATTEN = min(LIMITS["atten"][1], max(0.0, a.min_atten))
for k in cur:                                           # command line wins over the file at start-up
    v = getattr(a, k)
    if v is not None: cur[k] = clamp_atten(v) if k == "atten" else min(LIMITS[k][1], max(LIMITS[k][0], v))
cur["atten"] = clamp_atten(cur["atten"])

tb = TB()
tb.set_tx_atten(cur["atten"]); tb.set_freq_offset(cur["offset"])
def stop(*_):
    tb.stop(); tb.wait(); sys.exit(0)
signal.signal(signal.SIGINT, stop); signal.signal(signal.SIGTERM, stop)
if not a.verbose:
    # The radio library prints a 'U' on stderr whenever the transmit buffer runs empty, i.e. all the time between packets.
    # Send that C-level stderr to the null device but keep Python errors (tracebacks) visible on the real stderr.
    sys.stderr.flush()
    sys.stderr = os.fdopen(os.dup(2), "w", buffering=1)
    os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
tb.start()
print(f"TX ready: LibreSDR 192.168.3.56, ZMQ PULL tcp://0.0.0.0:30004, atten {cur['atten']:g} dB, offset {cur['offset']:g} Hz" + (f", minimum attenuation {MIN_ATTEN:g} dB" if MIN_ATTEN else ""), flush=True)
print(f"edit {SETTINGS} to change atten/offset while running", flush=True)

mtime = os.path.getmtime(SETTINGS) if os.path.exists(SETTINGS) else 0
while True:
    time.sleep(2)
    try: m = os.path.getmtime(SETTINGS)
    except OSError: continue
    if m == mtime: continue
    mtime = m
    new = read_settings()
    if "atten" not in new and cur["atten"] < MIN_ATTEN: new["atten"] = MIN_ATTEN     # the floor was raised above the current value
    if "atten" in new and new["atten"] != cur["atten"]:
        cur["atten"] = new["atten"]; tb.set_tx_atten(cur["atten"]); print(f"TX attenuation -> {cur['atten']:g} dB", flush=True)
    if "offset" in new and new["offset"] != cur["offset"]:
        cur["offset"] = new["offset"]; tb.set_freq_offset(cur["offset"]); print(f"TX frequency shift -> {cur['offset']:g} Hz", flush=True)
