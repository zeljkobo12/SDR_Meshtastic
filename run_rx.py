#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""run_rx.py - runs the headless RX flowgraph forever (for services / scheduled tasks).
Compile first:  grcc Meshtastic_EU_MediumFast_RTL_local.grc   (start_rx.bat does this for you)"""
import signal, sys, time, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Meshtastic_EU_MediumFast_RTL_local import Meshtastic_EU_MediumFast_RTL_local as TB

tb = TB()
def stop(*_):
    tb.stop(); tb.wait(); sys.exit(0)
signal.signal(signal.SIGINT, stop)
signal.signal(signal.SIGTERM, stop)
tb.start()
print("RX running: RTL-SDR -> MediumFast decoder -> ZMQ tcp://127.0.0.1:20002  (Ctrl+C to stop)", flush=True)
while True:
    time.sleep(3600)
