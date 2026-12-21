#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""rx_probe.py - looks at what the RX flowgraph really delivers, to tell real packets from garbage.

  python rx_probe.py              listen for 60 seconds, print each packet header, then a summary
  python rx_probe.py --seconds 180

Run it in the same folder as mesh.py (uses its mesh_config.json for the ZMQ address). Stop the web UI first or not - both can listen.
"""
import argparse, struct, sys, time
from collections import Counter, defaultdict

def parse(m):
    if len(m) < 16: return None
    dest, frm, pid, flags, ch, nh, rl = struct.unpack("<IIIBBBB", m[:16])
    return {"dest": dest, "frm": frm, "pid": pid, "hop_limit": flags & 7, "hop_start": flags >> 5, "hash": ch, "len": len(m)}

def summary(pkts):
    if not pkts: return "no packets received"
    out = [f"\n{len(pkts)} packets"]
    by = defaultdict(list)
    for p in pkts: by[p["hash"]].append(p)
    out.append("channel hash | packets | distinct senders | broadcasts | typical hop_start")
    for h, ps in sorted(by.items(), key=lambda x: -len(x[1]))[:8]:
        hs = Counter(p["hop_start"] for p in ps).most_common(1)[0][0]
        out.append(f"   0x{h:02x}      |  {len(ps):4d}   |   {len({p['frm'] for p in ps}):4d}           |  {sum(p['dest'] == 0xFFFFFFFF for p in ps):4d}      | {hs}")
    frm = Counter(p["frm"] for p in pkts)
    out.append("most frequent senders: " + ", ".join(f"!{f:08x}x{c}" for f, c in frm.most_common(5)))
    bc = sum(p["dest"] == 0xFFFFFFFF for p in pkts); hs_ok = sum(p["hop_start"] in (3, 5, 7) for p in pkts)
    out.append(f"broadcast: {bc}/{len(pkts)}   hop_start 3/5/7: {hs_ok}/{len(pkts)}   senders seen: {len(frm)}")
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--seconds", type=int, default=60); a = ap.parse_args()
    import zmq, mesh
    cfg = mesh.load_config()
    s = zmq.Context().socket(zmq.SUB); s.connect(f"tcp://{cfg['rx_host']}:{cfg['rx_port']}"); s.setsockopt(zmq.SUBSCRIBE, b"")
    s.setsockopt(zmq.RCVTIMEO, 1000)
    print(f"listening {a.seconds} s on tcp://{cfg['rx_host']}:{cfg['rx_port']} ...")
    pk, end = [], time.time() + a.seconds
    while time.time() < end:
        try: m = s.recv()
        except zmq.Again: continue
        p = parse(m)
        if not p: continue
        pk.append(p)
        print(f"{time.strftime('%H:%M:%S')} len {p['len']:3d}  to !{p['dest']:08x}  from !{p['frm']:08x}  id {p['pid']:08x}  hops {p['hop_limit']}/{p['hop_start']}  hash 0x{p['hash']:02x}")
    print(summary(pk))

if __name__ == "__main__":
    main()
