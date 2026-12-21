#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""level_probe.py - checks that the RX flowgraph delivers the level stream (port 20102) that the SNR display needs."""
import array, sys, time, zmq
port = int(sys.argv[1]) if len(sys.argv) > 1 else 20102
s = zmq.Context().socket(zmq.SUB); s.connect(f"tcp://127.0.0.1:{port}"); s.setsockopt(zmq.SUBSCRIBE, b"")
p = zmq.Poller(); p.register(s, zmq.POLLIN)
print(f"listening on port {port} for 10 s ...")
t0 = time.time(); vals = []; msgs = 0
while time.time() - t0 < 10:
    if p.poll(500):
        b = s.recv(); msgs += 1; a = array.array("f"); a.frombytes(b[:len(b)//4*4]); vals += list(a)
if not vals:
    print("NOTHING received. The RX flowgraph is not publishing levels: restart the RX window with the new .grc, and check that no old RX is still running.")
else:
    vals.sort()
    print(f"{len(vals)} values in {msgs} messages ({len(vals)/10:.0f} per second, expected about 40)")
    print(f"min {vals[0]:.3g}  median {vals[len(vals)//2]:.3g}  max {vals[-1]:.3g}")
    print("OK - the stream works." if len(vals) > 200 else "Too few values; the stream is slow.")
