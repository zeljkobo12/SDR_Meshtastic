#!/usr/bin/env python3
"""mesh_web.py - browser interface for the Meshtastic SDR client.

  python mesh_web.py                 serve http://127.0.0.1:8080   (open it in a browser)
  python mesh_web.py --port 9000
  python mesh_web.py --host 0.0.0.0  reachable from other machines (e.g. over WireGuard) - there is no login!
  python mesh_web.py --demo          simulated traffic, nothing is transmitted (to try the interface)

Needs mesh.py in the same folder (it provides the protocol code and mesh_config.json), plus pyzmq and cryptography.
Chat on the left, heard nodes on the right. Messages you send show a check mark once a relay repeats them.
"""
import argparse, json, math, os, queue, random, secrets, struct, sys, threading, time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import mesh
except ImportError:
    sys.exit("mesh.py must be in the same folder as mesh_web.py")

PALETTE = {"srbija": "#e0a800", "novisad": "#e5484d", "mediumfast": "#3b82f6"}      # default colours by channel name
EXTRA = ["#2fa36b", "#9b6bff", "#f08a24", "#14b8a6", "#d946a8"]                    # used for any other channel
MAX_TEXT = 200          # bytes (Meshtastic text payload limit is a little over 230)


ANN_KEEP = 100                                        # hidden 'announced itself' lines kept in the history
LEVEL_HZ = 40                                         # level values per second (1 Msps / 25000 in the flowgraph)


class State:
    def __init__(self, cfg, demo):
        self.cfg, self.demo = cfg, demo
        self.levels = deque(maxlen=LEVEL_HZ * 240)      # (time, power) from the RX flowgraph's level tap
        self.snr_why = ""; self.why_t = 0; self.noise = None; self.noise_t = 0; self.level_t = 0; self.demo_snr = None
        self.rx = mesh.Receiver(cfg)
        self.lock = threading.Lock()
        self.history = deque(maxlen=4000)     # chat entries (messages, trace lines, a limited number of 'announced itself' lines)
        self.ann_n = 0
        self.nodes = {}                       # id -> record
        self.clients = []                     # SSE queues
        self.next_beacon = 0.0
        self.pending = {}                     # traceroute request pid -> {"to": node id, "ts": time}
        self.last_trace = 0.0
        self.sent = {}                        # pid -> chat entry id
        self.nokey_t = {}; self.last_tr_reply = 0
        self.next_id = 1
        self.stats = {"decoded": 0, "other": 0, "bad": 0}
        self.other_hashes = Counter()
        self.last_rx = 0.0
        self.token = secrets.token_urlsafe(16)
        self.air = deque()                    # (time, seconds on air) of our own transmissions, last hour
        self.dirty = False
        self.state_file = os.path.join(os.path.dirname(os.path.abspath(mesh.CONFIG)), "mesh_state.json")
        if not demo: self.load_state()

    def _trim_ann(self):
        """Keep only the newest ANN_KEEP hidden 'announced itself' lines, so they cannot push real messages out of the history overnight."""
        drop, keep = self.ann_n - ANN_KEEP, []
        for e in self.history:
            if e.get("ann") and drop > 0: drop -= 1; continue
            keep.append(e)
        self.history.clear(); self.history.extend(keep)
        self.ann_n = sum(1 for e in self.history if e.get("ann"))

    # ---- saved state (chat history, nodes, keys survive a restart)
    def load_state(self):
        try:
            d = json.load(open(self.state_file, encoding="utf-8"))
            self.history.extend(d.get("history", []))
            self.ann_n = sum(1 for e in self.history if e.get("ann"))
            if self.ann_n > ANN_KEEP: self._trim_ann()
            self.next_id = max([e["id"] for e in self.history] + [d.get("next_id", 1) - 1]) + 1
            self.nodes = {int(k): v for k, v in d.get("nodes", {}).items()}
            self.rx.pubkeys.update({int(k): bytes.fromhex(v) for k, v in d.get("pubkeys", {}).items()})
            self.rx.names.update({int(k): v for k, v in d.get("names", {}).items()})
            print(f"restored {len(self.history)} messages and {len(self.nodes)} nodes from {os.path.basename(self.state_file)}")
        except FileNotFoundError:
            pass
        except Exception as e:
            print("could not read", self.state_file, "-", e, "(starting empty)")

    def save_state(self):
        with self.lock:
            if not self.dirty: return
            d = {"history": list(self.history)[-3000:], "next_id": self.next_id,
                 "nodes": {str(k): v for k, v in self.nodes.items()},
                 "pubkeys": {str(k): v.hex() for k, v in self.rx.pubkeys.items()},
                 "names": {str(k): v for k, v in self.rx.names.items() if k != self.cfg["sender_int"]}}
            self.dirty = False
        try:
            tmp = self.state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False)
            os.replace(tmp, self.state_file)
        except Exception as e:
            print("could not save state:", e)

    def save_loop(self):
        while True:
            time.sleep(20); self.save_state()

    # ---- airtime (own transmissions)
    def _air_add(self, pkt, repeat=1):                                   # lock must be held
        now = time.time()
        for _ in range(max(1, int(repeat))): self.air.append((now, mesh.airtime(len(pkt))))
        self.broadcast({"type": "stat", "stats": self.stat_view()})

    def note_air(self, pkt, repeat=1):
        with self.lock: self._air_add(pkt, repeat)

    def air_view(self):
        cut = time.time() - 3600
        while self.air and self.air[0][0] < cut: self.air.popleft()
        s = sum(a for t, a in self.air)
        return {"pct": round(s / 36, 2), "sec": round(s, 1), "n": len(self.air)}     # percent of one hour

    # ---- helpers (call with lock held unless noted)
    def broadcast(self, ev):
        data = json.dumps(ev)
        for q in list(self.clients):
            q.put(data)

    def node_view(self, n):
        return dict(n, id_hex=f"!{n['id']:08x}", has_key=n["id"] in self.rx.pubkeys)

    def snapshot(self):
        with self.lock:
            return {
                "type": "init", "token": self.token, "demo": self.demo,
                "me": {"name": self.cfg["long_name"], "short": self.cfg["short_name"], "id": f"!{self.cfg['sender_int']:08x}",
                       "lat": self.cfg.get("lat"), "lon": self.cfg.get("lon")},
                "channels": self.channel_colors(), "tx_channel": self.cfg["tx_channel"],
                "history": list(self.history),
                "nodes": [self.node_view(n) for n in self.nodes.values()],
                "stats": self.stat_view(),
                "beacon": {"next": self.next_beacon, "hours": float(self.cfg.get("beacon_hours") or 0)},
            }

    def channel_colors(self):
        out, extra = [], iter(EXTRA * 3)
        for c in self.cfg["channels"]:
            col = c.get("color") or PALETTE.get(c["name"].lower().replace(" ", "")) or next(extra)
            out.append({"name": c["name"], "color": col})
        return out

    def stat_view(self):
        lv = None if self.demo else (round(time.time() - self.level_t) if self.level_t else -1)   # -1: never received
        return dict(self.stats, air=self.air_view(), level=lv, snr_why=self.snr_why, last_rx=self.last_rx, top_other=[[f"{h:#04x}", c] for h, c in self.other_hashes.most_common(4)])

    def touch_node(self, r, name=None, short=None, snr=None):
        n = self.nodes.setdefault(r["frm"], {"id": r["frm"], "name": self.rx.names.get(r["frm"], ""), "short": "",
                                             "last": 0, "count": 0, "hops": None, "channel": ""})
        if name: n["name"] = name
        if short: n["short"] = short
        n["last"], n["count"], n["channel"] = r["ts"], n["count"] + 1, r["channel"]
        if snr is not None:
            n["snr"] = snr; h = n.setdefault("snr_hist", []); h.append(snr); del h[:-24]
        ex = r.get("extra") or {}
        for k in ("lat", "lon", "alt", "batt", "volt", "temp", "hum"):
            if k in ex: n[k] = ex[k]
        if "lat" in ex: n["pos_t"] = r["ts"]
        self.dirty = True
        if r["hop_start"]:
            n["hops"] = max(0, r["hop_start"] - r["hop_limit"])
        self.broadcast({"type": "node", "node": self.node_view(n)})

    def find_pid(self, pid):
        for e in reversed(self.history):
            if pid and e.get("pid") == pid:
                return e
        return None

    def quote_of(self, pid):
        e = self.find_pid(pid)
        if not e: return {"pid": pid, "eid": None, "name": None, "text": None}
        return {"pid": pid, "eid": e["id"], "name": "You" if e["dir"] == "out" else e["name"], "text": e["text"][:90]}

    def add_reaction(self, target, who, emoji):
        target.setdefault("reactions", []).append({"e": emoji, "name": who})
        self.broadcast({"type": "react", "id": target["id"], "reactions": target["reactions"]})

    def add_chat(self, entry):
        entry["id"] = self.next_id; self.next_id += 1
        self.history.append(entry); self.dirty = True
        if entry.get("ann"):
            self.ann_n += 1
            if self.ann_n > ANN_KEEP + 50: self._trim_ann()
        self.broadcast({"type": "msg", "msg": entry})
        return entry

    # ---- incoming packets
    def on_packet(self, raw):
        with self.lock:
            r = self.rx.decode(raw)
            if r is None:
                return
            self.last_rx = r["ts"]
            if r["type"] == "own":
                mid = self.sent.pop(r["pid"], None)
                if mid:
                    for e in self.history:
                        if e["id"] == mid:
                            e["acked"] = max(0, r["hop_start"] - r["hop_limit"]) or 1
                            self.broadcast({"type": "ack", "id": mid, "hops": e["acked"]})
            elif r["type"] == "other":
                self.stats["other"] += 1; self.other_hashes[r["hash"]] += 1
            elif r["type"] == "bad" and r.get("damaged"):
                self.stats["damaged"] = self.stats.get("damaged", 0) + 1     # shown only with "show announcements"
                self.add_chat({"dir": "sys", "ts": r["ts"], "channel": r.get("channel", ""), "ann": True,
                               "text": f"damaged packet from {self.rx.who(r['frm'])} ({len(r['raw']) // 2} bytes, not text) {r['raw'][:44]}"})
            elif r["type"] == "bad":
                self.stats["bad"] += 1
                if r.get("nokey") and time.time() - self.nokey_t.get(r["frm"], 0) > 600:
                    self.nokey_t[r["frm"]] = time.time()
                    self.add_chat({"dir": "sys", "ts": r["ts"], "channel": "direct", "text":
                        f"A private packet from {self.rx.who(r['frm'])} could not be read: its public key is not known yet "
                        "(it is learned from that node's node info; ask it to send its node info, or wait)."})
            else:
                self.stats["decoded"] += 1
                me = self.cfg["sender_int"]
                if r["frm"] == me:
                    mid = self.sent.pop(r["pid"], None)                    # our own packet, repeated by a relay
                    if mid:
                        for e in self.history:
                            if e["id"] == mid:
                                e["acked"] = max(0, r["hop_start"] - r["hop_limit"]) or 1
                                self.broadcast({"type": "ack", "id": mid, "hops": e["acked"]})
                else:
                    short = r["short"] if r["port"] == 4 else None
                    nm = r["body"].rsplit(" (", 1)[0] if r["port"] == 4 else None
                    snr = self.snr_for(r["ts"])
                    self.touch_node(r, name=nm, short=short, snr=snr)
                    if r["port"] == 70 and r["to"] == me and r.get("want") and not r["request_id"]:
                        self.answer_traceroute(r, snr)                               # somebody traces the route to us
                    pend = self.pending.pop(r["request_id"], None) if (r["port"] == 70 and r["request_id"]) else None
                    target = self.find_pid(r["reply_id"]) if (r["port"] == 1 and r["emoji"] and r["reply_id"]) else None
                    if pend and r["route"] is not None:                          # answer to one of our traceroutes
                        self.add_chat({"dir": "sys", "ts": r["ts"], "channel": "traceroute", "text": "traceroute result", "trace": self.format_trace(r, pend, snr)})
                    elif target:                                                 # a reaction to a message we know
                        self.add_reaction(target, self.rx.who(r["frm"]), r["body"].strip()[:16])
                    elif r["port"] == 1:
                        dest = "" if r["to"] == 0xFFFFFFFF else self.rx.who(r["to"])
                        self.add_chat({"dir": "in", "ts": r["ts"], "channel": r["channel"], "frm": r["frm"],
                                       "name": self.rx.who(r["frm"]), "to": dest, "private": r["to"] == me, "text": r["body"],
                                       "hops": max(0, r["hop_start"] - r["hop_limit"]), "hop_start": r["hop_start"],
                                       "pid": r["pid"], "reply": self.quote_of(r["reply_id"]) if r["reply_id"] else None, "snr": snr})
                    elif r["port"] == 4:
                        self.add_chat({"dir": "sys", "ts": r["ts"], "channel": r["channel"], "text": f"{r['body']} announced itself", "ann": True})
            self.broadcast({"type": "stat", "stats": self.stat_view()})

    def answer_traceroute(self, r, snr):
        """Reply to a traceroute request addressed to us and log it in the Traces tab (call with the lock held)."""
        now, me, frm = time.time(), self.cfg["sender_int"], r["frm"]
        rt = r["route"] or {"route": [], "snr_towards": []}
        hops = max(0, r["hop_start"] - r["hop_limit"])
        named = [self.rx.who(n) for n in rt["route"] if n != 0xFFFFFFFF]
        info = f"{hops} hop{'s' if hops != 1 else ''}" + (f" via {', '.join(named)}" if named else "")
        if snr is not None: info += f" · SNR {snr:.1f} dB"
        info += " · private" if r["channel"] == "direct" else f" · {r['channel']}"
        status = None
        if now - self.last_tr_reply < 8:
            status = "not answered (too soon after the previous one)"                  # airtime guard
        else:
            route, snrs = list(rt["route"]), list(rt["snr_towards"])
            while len(route) < hops: route.append(0xFFFFFFFF)                         # relays that could not name themselves
            while len(snrs) < len(route): snrs.append(-128)
            snrs.append(max(-127, min(127, round(snr * 4))) if snr is not None else -128)   # our own reception of the last link
            data = mesh.data_traceroute_reply(r["pid"], route, snrs)
            lim = r["hop_start"] or self.cfg["hops"]
            try:
                if r["channel"] == "direct":
                    pub = self.rx.pubkeys.get(frm)
                    if not pub: status = "not answered (public key unknown)"
                    else: pkt = mesh.build_packet_dm(self.cfg, data, me, frm, pub, lim)
                else:
                    cn, ck = mesh.find_channel(self.cfg, r["channel"]); pkt = mesh.build_packet(data, me, frm, cn, ck, lim)
            except SystemExit:
                status = "not answered (channel unknown)"
            if status is None:
                self.last_tr_reply = now
                if not self.demo: mesh.transmit(self.cfg, pkt, 1, False)
                self._air_add(pkt); status = "answered"
        self.add_chat({"dir": "sys", "ts": now, "channel": "traces",
                       "text": f"🔎 {self.rx.who(frm)} (!{frm:08x}) traced the route to us · {info} · {status}"})

    # ---- signal level (SNR estimate from the level tap)
    def level_loop(self):
        import zmq, array
        addr = f"tcp://{self.cfg.get('level_host', self.cfg['rx_host'])}:{self.cfg.get('level_port', 20102)}"
        s = zmq.Context().socket(zmq.SUB)
        s.connect(addr); s.setsockopt(zmq.SUBSCRIBE, b"")
        print("level stream:", addr)
        while True:
            try:
                b = s.recv()
                a = array.array("f"); a.frombytes(b[:len(b) // 4 * 4])
                now = time.time(); n = len(a)
                for i, p in enumerate(a):
                    if p == p and p < 1e30: self.levels.append((now - (n - 1 - i) / LEVEL_HZ, p))
                self.level_t = now
            except Exception as e:
                print("level stream error:", e); time.sleep(2)

    def snr_for(self, ts):
        """SNR in dB of the packet that was just decoded: strongest level in the last ~2 s over the noise floor."""
        if self.demo:
            return self.demo_snr
        why = None
        if time.time() - self.level_t > 5:
            why = "no recent level data"                  # old flowgraph, or RX not running
        else:
            data = list(self.levels)
            if time.time() - self.noise_t > 5 or self.noise is None:
                vals = sorted(p for t, p in data if t > ts - 120)
                if len(vals) < 200: why = "still collecting noise data (%d values)" % len(vals)
                else: self.noise = vals[len(vals) // 5]; self.noise_t = time.time()
            if why is None:
                pk = max((p for t, p in data if ts - 4.0 <= t <= ts + 0.3), default=None)
                if pk is None or not self.noise or self.noise <= 0: why = "no level values near the packet"
        if why:
            self.snr_why = why
            if time.time() - self.why_t > 30: print("SNR not available:", why); self.why_t = time.time()
            return None
        self.snr_why = ""
        return round(10 * math.log10(max(pk / self.noise - 1, 0.01)), 1)

    def rx_loop(self):
        import zmq
        s = zmq.Context().socket(zmq.SUB)
        s.connect(f"tcp://{self.cfg['rx_host']}:{self.cfg['rx_port']}")
        s.setsockopt(zmq.SUBSCRIBE, b"")
        while True:
            self.on_packet(s.recv())

    # ---- outgoing
    def send(self, kind, channel, text, repeat, to=None, reply_pid=None, auto=False):
        try:
            name, key = mesh.find_channel(self.cfg, channel)
        except SystemExit as e:
            return {"ok": False, "error": str(e)}
        sender = self.cfg["sender_int"]
        if kind == "text":
            text = (text or "").strip()
            if not text: return {"ok": False, "error": "empty message"}
            if len(text.encode()) > MAX_TEXT: return {"ok": False, "error": f"too long (max {MAX_TEXT} bytes)"}
            try: reply_pid = int(reply_pid) if reply_pid else None
            except (TypeError, ValueError): reply_pid = None
            data = mesh.data_text(text, reply_id=reply_pid)
        elif kind == "position":
            try: data = mesh.position_data(self.cfg)
            except SystemExit as e: return {"ok": False, "error": str(e)}
            text = f"position sent: {self.cfg['lat']}, {self.cfg['lon']}" + (" (automatic)" if auto else "")
        else:
            data = mesh.data_nodeinfo(sender, self.cfg["long_name"], self.cfg["short_name"], mesh.get_pubkey(self.cfg))
            text = f"node name sent: {self.cfg['long_name']} ({self.cfg['short_name']})" + (" (automatic)" if auto else "")
        dest, dest_name = 0xFFFFFFFF, ""
        if to and kind == "text":                      # private message: addressed to one node id
            try: dest = int(str(to).lstrip("!"), 16)
            except ValueError: return {"ok": False, "error": "bad node id"}
            if not 0 < dest < 0xFFFFFFFF: return {"ok": False, "error": "bad node id"}
            dest_name = self.rx.who(dest)
        if dest != 0xFFFFFFFF:                         # private message: public-key encrypted, needs the recipient's key
            pub = self.rx.pubkeys.get(dest)
            if not pub:
                return {"ok": False, "error": f"no public key heard yet for {dest_name} - wait until it sends its node info (it appears with a key mark in the list)"}
            name = "direct"
            pkt = mesh.build_packet_dm(self.cfg, data, sender, dest, pub, self.cfg["hops"])
        else:
            pkt = mesh.build_packet(data, sender, dest, name, key, self.cfg["hops"])
        pid = struct.unpack("<I", pkt[8:12])[0]
        repeat = max(1, min(int(repeat or 1), 6))
        if self.demo:
            threading.Timer(1.5, self._demo_relay, args=(pkt,)).start()
        else:
            mesh.transmit(self.cfg, pkt, repeat, False)
        self.note_air(pkt, repeat)
        with self.lock:
            e = self.add_chat({"dir": "out" if kind == "text" else "sys", "ts": time.time(), "channel": name,
                               "name": self.cfg["long_name"], "text": text, "repeat": repeat, "to": dest_name,
                               "pid": pid, "reply": self.quote_of(reply_pid) if (kind == "text" and reply_pid) else None,
                               "ann": bool(auto)})
            if kind == "text":
                self.sent[pid] = e["id"]
        return {"ok": True}

    def react(self, pid, emoji):
        with self.lock:
            target = self.find_pid(pid)
        emoji = (emoji or "").strip()
        if not target: return {"ok": False, "error": "that message is no longer in the history"}
        if not emoji or len(emoji.encode()) > 16: return {"ok": False, "error": "bad emoji"}
        if target["channel"] == "direct": return {"ok": False, "error": "reactions are only sent on channels, not on private messages"}
        try: name, key = mesh.find_channel(self.cfg, target["channel"])
        except SystemExit as e: return {"ok": False, "error": str(e)}
        pkt = mesh.build_packet(mesh.data_text(emoji, reply_id=pid, emoji=True), self.cfg["sender_int"], 0xFFFFFFFF, name, key, self.cfg["hops"])
        if not self.demo: mesh.transmit(self.cfg, pkt, 1, False)
        self.note_air(pkt)
        with self.lock:
            self.add_reaction(target, "You", emoji)
        return {"ok": True}

    def _snr(self, v):
        return "?" if v == -128 else f"{v / 4:g} dB"

    def format_trace(self, r, pend, own_snr=None):
        """Structured result for the page: one list of nodes with TX/RX SNR per link (or two lists when the way back differs)."""
        rt = r["route"]
        who = lambda n: "Unknown relay (name hidden)" if n == 0xFFFFFFFF else self.rx.who(n)
        db = lambda v: None if v == -128 else v / 4
        me, tgt = self.cfg["long_name"], who(pend["to"])
        nodes = [me] + [who(n) for n in rt["route"]] + [tgt]
        links = len(nodes) - 1
        hops_back = max(0, r["hop_start"] - r["hop_limit"])
        unk = sum(1 for n in rt["route"] if n == 0xFFFFFFFF)
        if rt["route"]:
            summary = f"{len(rt['route'])} intermediate node{'s' if len(rt['route']) > 1 else ''}"
            if unk: summary += f" ({unk} not named: relays cannot add themselves to an encrypted direct request)"
        elif hops_back: summary = f"reply came back over {hops_back} hop{'s' if hops_back > 1 else ''} - relays are not listed (encrypted direct messages)"
        else: summary = "Direct connection"
        snr_t = [db(v) for v in rt["snr_towards"]] if len(rt["snr_towards"]) == links else [None] * links
        t = {"me": me, "to": tgt, "summary": summary}
        if rt["route_back"] == rt["route"][::-1]:
            snr_b = [db(v) for v in rt["snr_back"]] if len(rt["snr_back"]) == links else [None] * links
            if snr_b and snr_b[-1] is None and own_snr is not None:
                snr_b[-1] = own_snr; t["summary"] += " · last RX value measured by this receiver (estimate)"
            t.update(sym=True, nodes=nodes, tx=snr_t, rx=snr_b[::-1])
        else:
            bk = [who(n) for n in rt["route_back"]]
            bk += ["Unknown relay (name hidden)"] * max(0, hops_back - len(bk))            # the reply was relayed more often than it was listed
            back = [tgt] + bk + [me]
            snr_b = [db(v) for v in rt["snr_back"]] if len(rt["snr_back"]) == len(back) - 1 else [None] * (len(back) - 1)
            if snr_b and snr_b[-1] is None and own_snr is not None:
                snr_b[-1] = own_snr; t["summary"] += " · last RX value measured by this receiver (estimate)"
            t.update(sym=False, fwd={"nodes": nodes, "snr": snr_t}, back={"nodes": back, "snr": snr_b})
        return t

    def traceroute(self, to, via_channel=None):
        try: dest = int(str(to).lstrip("!"), 16)
        except ValueError: return {"ok": False, "error": "click a node in the list first"}
        if not 0 < dest < 0xFFFFFFFF: return {"ok": False, "error": "click a node in the list first"}
        pub = self.rx.pubkeys.get(dest)
        if not via_channel and not pub: return {"ok": False, "error": f"no public key heard yet for {self.rx.who(dest)} - wait for its node info (🔑 mark)"}
        if time.time() - self.last_trace < 30: return {"ok": False, "error": "wait 30 seconds between traceroutes (airtime)"}
        if via_channel:           # encrypted with the channel key: relays can read it and add their names (the target may refuse such requests)
            try: cn, ck = mesh.find_channel(self.cfg, via_channel)
            except SystemExit: return {"ok": False, "error": "unknown channel"}
            pkt = mesh.build_packet(mesh.data_traceroute(), self.cfg["sender_int"], dest, cn, ck, self.cfg["hops"])
        else:
            pkt = mesh.build_packet_dm(self.cfg, mesh.data_traceroute(), self.cfg["sender_int"], dest, pub, self.cfg["hops"])
        pid = struct.unpack("<I", pkt[8:12])[0]
        if self.demo: threading.Timer(2.0, self._demo_trace_reply, args=(pid, dest)).start()
        else: mesh.transmit(self.cfg, pkt, 1, False)
        self.note_air(pkt)
        with self.lock:
            self.last_trace = time.time(); self.pending[pid] = {"to": dest, "ts": time.time()}
            self.add_chat({"dir": "sys", "ts": time.time(), "channel": "traceroute", "text": f"Traceroute request sent to {self.rx.who(dest)} - waiting for the answer…"})
        return {"ok": True}

    def _demo_trace_reply(self, req_pid, dest):
        k = DEMO_KEYS.get(dest)
        if not k: return
        mid = [0x433CA2EC] if dest != 0x433CA2EC else []
        rd = (mesh.f_bytes(1, b"".join(struct.pack("<I", n) for n in mid)) if mid else b"") + \
             mesh.f_bytes(2, b"".join(mesh.varint(v) for v in ([22, 14] if mid else [26]))) + \
             (mesh.f_bytes(3, b"".join(struct.pack("<I", n) for n in mid)) if mid else b"") + \
             mesh.f_bytes(4, b"".join(mesh.varint(v) for v in ([10, 18] if mid else [24])))
        data = mesh.f_varint(1, 70) + mesh.f_bytes(2, rd) + mesh.varint((6 << 3) | 5) + struct.pack("<I", req_pid)
        pid = random.getrandbits(32)
        from cryptography.hazmat.primitives import serialization as ser
        mypub = mesh.get_pubkey(self.cfg)
        pkt = struct.pack("<IIIBBBB", self.cfg["sender_int"], dest, pid, 0x63, 0, 0, 0) + mesh.pkc_encrypt(k, mypub, pid, dest, data)
        self.on_packet(pkt)

    # ---- automatic node info / position
    def beacon_file(self):
        return os.path.join(os.path.dirname(os.path.abspath(mesh.CONFIG)), "beacon_state.json")

    def beacon_loop(self):
        hours = float(self.cfg.get("beacon_hours") or 0)
        if hours <= 0: return
        period = hours * 3600
        chans = self.cfg.get("beacon_channels") or [self.cfg["tx_channel"]]
        try: last = float(json.load(open(self.beacon_file())).get("last", 0))
        except (OSError, ValueError, AttributeError): last = 0.0
        self.next_beacon = max(time.time() + 30, last + period)        # after a restart do not repeat too soon
        self.broadcast({"type": "beacon", "next": self.next_beacon, "hours": hours})
        while True:
            time.sleep(max(1, self.next_beacon - time.time()))
            last = time.time()
            try: json.dump({"last": last}, open(self.beacon_file(), "w"))     # remember before sending, so a restart does not repeat it
            except OSError: pass
            for ch in chans:
                self.send("nodeinfo", ch, "", 1, auto=True)
                time.sleep(20)                                           # keep the airtime low
                if self.cfg.get("beacon_position", True) and self.cfg.get("lat") is not None:
                    self.send("position", ch, "", 1, auto=True)
                    time.sleep(20)
            self.next_beacon = last + period
            self.broadcast({"type": "beacon", "next": self.next_beacon, "hours": hours})

    def clear(self, tab="all"):
        """Clear one tab's messages ("all" = every tab). Tabs: a channel name, or "direct" (private messages and traceroutes)."""
        tab = tab or "all"
        with self.lock:
            if tab == "all":
                self.history.clear(); self.sent.clear(); self.ann_n = 0
            else:
                inside = (lambda ch: ch in ("direct", "traceroute")) if tab == "direct" else (lambda ch: ch == tab)
                gone = {e["id"] for e in self.history if inside(e.get("channel", ""))}
                keep = [e for e in self.history if e["id"] not in gone]
                self.history.clear(); self.history.extend(keep); self.ann_n = sum(1 for e in self.history if e.get("ann"))
                for pid, mid in list(self.sent.items()):
                    if mid in gone: del self.sent[pid]
            self.dirty = True
            self.broadcast({"type": "clear", "tab": tab})
        return {"ok": True}

    def _demo_relay(self, pkt):                       # simulate a relay repeating our packet one hop later
        b = bytearray(pkt); b[12] = (b[12] & 0xE0) | ((b[12] & 7) - 1)
        self.on_packet(bytes(b))


# --------------------------------------------------------------------- demo traffic
DEMO_KEYS = {}                                          # demo node id -> X25519 private key (so demo nodes can answer a traceroute)


def demo_loop(st):
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization as ser
    names = [("Obrenovac005", "Obr5"), ("FenOnLine", "e516"), ("Pera Sateli", "Pera"), ("SD_zlatnobrdo", "SDZ"), ("MeshNik", "VNik")]
    ids = [0x433CA2EC, 0xD420E516, 0xACAA53E4, 0x6057CCEC, 0x9EA0C7A8]
    texts = ["Dobro vece svima", "Ima li koga u Novom Sadu?", "Test, cuje li me neko", "Pozdrav sa Fruske gore", "73 de YU1XYZ"]
    chans = [c["name"] for c in st.cfg["channels"]]
    POS = [(44.8231, 20.4504), (44.9, 20.3), (44.7, 20.6), (45.0, 20.5), (44.75, 20.35)]
    time.sleep(1)
    for i, (nm, sh) in enumerate(names):                          # everyone announces first
        ch = random.choice(chans[:2]); n, k = mesh.find_channel(st.cfg, ch)
        DEMO_KEYS[ids[i]] = x25519.X25519PrivateKey.generate()
        pub = DEMO_KEYS[ids[i]].public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        st.on_packet(mesh.build_packet(mesh.data_nodeinfo(ids[i], nm, sh, pub), ids[i], 0xFFFFFFFF, n, k, random.choice([3, 5, 7])))
        time.sleep(0.3)
    while True:
        i = random.randrange(len(ids)); ch = random.choice(chans[:2]); n, k = mesh.find_channel(st.cfg, ch)
        r = random.random(); hs = random.choice([3, 5, 7])
        with st.lock: known = [e for e in st.history if e.get("pid") and e["dir"] == "in"]
        if r < 0.15 and known:                                          # a reaction to an earlier message
            data = mesh.data_text(random.choice(["👍", "❤️", "😂"]), reply_id=random.choice(known)["pid"], emoji=True)
        elif r < 0.3 and known:                                         # a reply
            data = mesh.data_text(random.choice(["Slazem se 👍", "Cujem te dobro", "Hvala!"]), reply_id=random.choice(known)["pid"])
        elif r < 0.5: data = mesh.data_text(random.choice(texts))
        elif r < 0.8: data = mesh.data_telemetry(random.choice([34, 58, 81, 100, 101]), round(random.uniform(3.5, 4.2), 2), round(random.uniform(-2, 24), 1) if random.random() < .5 else None)
        else:
            la, lo = POS[i]; data = mesh.data_position(la + random.uniform(-.0002, .0002), lo, 100)
        p = bytearray(mesh.build_packet(data, ids[i], 0xFFFFFFFF, n, k, hs)); p[12] = (p[12] & 0xE0) | random.randint(0, hs)
        st.demo_snr = round(random.uniform(-9, 14), 1)
        st.on_packet(bytes(p))
        for _ in range(random.randint(0, 3)):                        # traffic on channels we have no key for
            st.on_packet(mesh.build_packet(mesh.data_text("x"), random.getrandbits(32), 0xFFFFFFFF, "Other%d" % random.randint(1, 4), mesh.DEFAULT_KEY, 3))
        time.sleep(random.uniform(2, 5))


# --------------------------------------------------------------------- web page
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content">
<meta name="theme-color" content="#12151a"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes">
<title>Mesh SDR</title>
<link rel="icon" type="image/svg+xml" href="%%ICON%%">
<style>
:root{--bg:#f4f5f7;--panel:#fff;--ink:#1b1f24;--mute:#68717d;--line:#dde1e6;--accent:#1f7a52;--accent-ink:#fff;--out:#e3f3ea;--in:#eef0f3;--sys:#8a6d00;--warn:#b3261e}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#12151a;--panel:#1a1e25;--ink:#e6e9ee;--mute:#8d96a3;--line:#2b313b;--accent:#35b27a;--accent-ink:#062014;--out:#173528;--in:#242a33;--sys:#d6b341;--warn:#ff8a80}}
:root[data-theme=dark]{--bg:#12151a;--panel:#1a1e25;--ink:#e6e9ee;--mute:#8d96a3;--line:#2b313b;--accent:#35b27a;--accent-ink:#062014;--out:#173528;--in:#242a33;--sys:#d6b341;--warn:#ff8a80}
*{box-sizing:border-box}html,body{height:100%;height:100dvh}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:14px;padding:10px 16px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap}
header h1{font-size:16px;margin:0;font-weight:650}header .me{color:var(--mute);font-size:13px}
.spacer{flex:1}.pill{font-size:12px;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--mute);white-space:nowrap}
.pill.warn{color:var(--sys);border-color:var(--sys)}
.pill.ok{color:var(--accent);border-color:var(--accent)}.pill.bad{color:var(--warn);border-color:var(--warn)}
main{flex:1;min-height:0;display:grid;grid-template-columns:300px 1fr;gap:12px;padding:12px 16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;min-height:0;display:flex;flex-direction:column}
.card h2{font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:var(--mute);margin:0;padding:10px 14px;border-bottom:1px solid var(--line);font-weight:600}
#log{flex:1;overflow:auto;padding:12px 14px;display:flex;flex-direction:column;gap:8px}
.msg{max-width:78%;padding:7px 11px;border-radius:12px;background:var(--in);align-self:flex-start;word-wrap:anywhere}
.msg.out{background:var(--out);align-self:flex-end}
.meta{font-size:12px;color:var(--mute);display:flex;gap:8px;flex-wrap:wrap;margin-bottom:1px}
.meta b{color:var(--ink);font-weight:600}.tag{border:1px solid var(--line);border-radius:5px;padding:0 5px}
.sys{align-self:center;font-size:12.5px;color:var(--sys);text-align:center;max-width:90%}
.snr{font-variant-numeric:tabular-nums;font-weight:600}.snr.g{color:#2e9e5e}.snr.y{color:#c79a00}.snr.r{color:#d9534f}
.hide-ann .ann{display:none}.ack{color:var(--accent);font-weight:600}.empty{color:var(--mute);text-align:center;margin:auto;font-size:14px}
#nodes{flex:1;overflow:auto;margin:0;padding:6px;list-style:none}
#nodes li{padding:7px 9px;border-radius:8px;display:grid;grid-template-columns:1fr auto;gap:0 8px}
#nodes li:hover{background:var(--in)}#nodes .n{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#nodes .s{color:var(--mute);font-size:12px}#nodes .r{text-align:right;color:var(--mute);font-size:12px}
.card h2 small{text-transform:none;letter-spacing:0;font-weight:400;margin-left:6px}
.hd{display:flex;align-items:center;justify-content:space-between}.hd button{padding:2px 9px;font-size:12px}
#nodes li{cursor:pointer}#nodes li.sel{background:var(--out);outline:1px solid var(--accent)}
.to{display:none;align-items:center;gap:6px;padding:6px 10px;border-radius:8px;border:1px solid var(--accent);color:var(--accent);font-size:13px}
.to.on{display:inline-flex}.to button{padding:0 6px;border:0;background:none;color:inherit}.priv{border-color:var(--sys)!important;color:var(--sys)!important}
.quote{border-left:3px solid var(--line);padding:2px 8px;margin:2px 0 5px;color:var(--mute);font-size:13px;background:rgba(127,127,127,.1);border-radius:4px;cursor:pointer}
.quote b{color:var(--ink);font-weight:600}.flash{animation:fl 1.4s}@keyframes fl{0%{box-shadow:0 0 0 3px var(--accent)}100%{box-shadow:0 0 0 0 transparent}}
.acts{display:none;margin-left:auto;gap:2px}.msg:hover .acts{display:inline-flex}@media(hover:none){.acts{display:inline-flex}}
.acts button,.emo{border:0;background:none;padding:0 4px;font-size:14px;line-height:1.3;cursor:pointer}
.reacts{display:flex;gap:4px;flex-wrap:wrap;margin-top:4px}.react{font-size:13px;border:1px solid var(--line);border-radius:999px;padding:0 7px;background:var(--panel)}
.pop{position:fixed;z-index:20;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:6px;box-shadow:0 6px 24px rgba(0,0,0,.25);display:none;flex-wrap:wrap;gap:2px;max-width:300px}
.pop.on{display:flex}.pop button{border:0;background:none;font-size:20px;padding:3px 5px;border-radius:6px}.pop button:hover{background:var(--in)}
#nsearch{margin:8px 8px 0;padding:6px 10px;font-size:14px}.over{color:var(--warn)!important}
.trace{align-self:center;width:min(440px,94%);border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:10px 14px;font-size:14px}
.trace h3{margin:0 0 2px;font-size:14px}.trace .sub{color:var(--mute);font-size:12.5px;border-bottom:1px solid var(--line);padding-bottom:6px;margin-bottom:8px}
.trace .nd{display:flex;align-items:center;gap:10px;margin:2px 0}.badge{font-size:11.5px;font-weight:600;padding:1px 9px;border-radius:999px;color:#fff}
.b-src{background:#3f9d4d}.b-hop{background:#b7791f}.b-dst{background:#2b8fc7}
.trace .lk{display:flex;gap:12px;align-items:center;margin:2px 0 2px 6px;font-size:12.5px}.tx{color:#3f9d4d}.rx{color:#2b8fc7}
.trace h4{margin:8px 0 2px;font-size:12px;color:var(--mute);text-transform:uppercase;letter-spacing:.04em}
#maptip{position:fixed;z-index:60;pointer-events:none;max-width:min(340px,90vw);background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:8px 11px;box-shadow:0 6px 22px rgba(0,0,0,.45);font-size:13px;line-height:1.4}#maptip[hidden]{display:none}#maptip b{font-size:14.5px;overflow-wrap:anywhere}#maptip .tb+div{margin-top:6px;padding-top:6px;border-top:1px solid var(--line)}#maptip .m{color:var(--mute)}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.55);display:none;align-items:center;justify-content:center;z-index:30}.modal.on{display:flex}
.modal .trace{width:min(480px,94%);padding:16px 18px;align-self:auto}.modal .x{float:right;border:0;background:none;font-size:18px;padding:0 4px}
[hidden]{display:none!important}
.tabs{display:flex;gap:6px;padding:8px 10px 0;border-bottom:1px solid var(--line);overflow-x:auto}
.tab{--tc:var(--accent);border:1px solid var(--line);border-bottom:0;background:color-mix(in srgb,var(--tc) 9%,transparent);padding:8px 14px 7px;color:var(--ink);cursor:pointer;white-space:nowrap;border-radius:10px 10px 0 0;font-size:15px;opacity:.85;margin-bottom:-1px}
.tab::before{content:"";display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--tc);margin-right:7px}
.tab:hover{background:color-mix(in srgb,var(--tc) 20%,transparent);opacity:1}
@keyframes tabflash{0%,100%{box-shadow:0 0 0 0 transparent;background:color-mix(in srgb,var(--tc) 9%,transparent)}50%{box-shadow:0 0 10px 2px var(--tc);background:color-mix(in srgb,var(--tc) 45%,transparent)}}
.tab.unread:not(.on){animation:tabflash 1.1s ease-in-out infinite;font-weight:700;opacity:1}
@media(prefers-reduced-motion:reduce){.tab.unread:not(.on){animation:none;background:color-mix(in srgb,var(--tc) 40%,transparent)}}
.chk{font-size:13px;color:var(--mute);white-space:nowrap;display:inline-flex;gap:4px;align-items:center}
.tab.on{background:color-mix(in srgb,var(--tc) 24%,var(--panel));border:1px solid var(--tc);border-bottom:4px solid var(--tc);font-weight:700;opacity:1;padding-bottom:5px}
.tab .n{display:inline-block;min-width:18px;padding:0 5px;margin-left:6px;border-radius:999px;background:var(--tc,var(--accent));color:#fff;font-size:11px;font-weight:600;text-align:center}
.stats{padding:9px 14px;border-top:1px solid var(--line);font-size:12px;color:var(--mute)}
form{grid-column:1 / -1;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
select,input,button{font:inherit;color:var(--ink);background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
#text{flex:1;min-width:180px}button{cursor:pointer}button.primary{background:var(--accent);color:var(--accent-ink);border-color:var(--accent);font-weight:600}
button:disabled{opacity:.5;cursor:default}#rep{width:62px}.count{font-size:12px;color:var(--mute);min-width:44px;text-align:right}
.err{color:var(--warn);font-size:13px;width:100%}
.pills{display:contents}.views,#moreb{display:none}#more{display:contents}#last{order:1}#conn{order:2}
@media(max-width:760px){
 header{padding:8px 12px;padding-top:max(8px,env(safe-area-inset-top));gap:6px 10px}header .me,header .spacer{display:none}header h1{flex:1}#conn,#last{order:0}.pills{order:1}
 .pills{display:flex;align-items:center;gap:6px;overflow-x:auto;width:100%;flex-wrap:nowrap;scrollbar-width:none;padding-bottom:2px}.pills::-webkit-scrollbar{display:none}
 .pills .pill,.pills label.pill{flex:none;padding:6px 11px;font-size:13px}
 .views{display:flex;gap:8px;padding:8px 10px 0}.views button{flex:1;padding:10px 0;font-weight:650;min-height:44px}
 .views button.on{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}
 main{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(0,1fr) auto;padding:8px 10px calc(8px + env(safe-area-inset-bottom));gap:8px}
 body[data-view=chat] main>section:first-child{display:none}
 body[data-view=nodes] main>section:nth-child(2),body[data-view=nodes] form{display:none}
 .card h2 small{display:none}.msg{max-width:94%}
 #nodes li{padding:11px 10px;border-bottom:1px solid var(--line);border-radius:0}#nodes .n{font-size:16px}
 select,input:not([type=checkbox]),button{font-size:16px;min-height:44px}
 button.pill{min-height:36px}.hd button{min-height:34px;padding:2px 12px}.card{min-width:0}
 #nsearch{margin:8px}
 .tabs{flex-wrap:nowrap;scrollbar-width:none;-webkit-overflow-scrolling:touch}.tabs::-webkit-scrollbar{display:none}
 .tab{flex:none;min-height:44px;padding:10px 14px 9px}
 .acts button,.emo{font-size:18px;padding:4px 8px;min-height:36px}
 form{display:grid;grid-template-columns:minmax(0,1fr) auto auto auto;gap:6px;align-items:stretch}
 form>*{min-width:0}
 form .to{order:1;grid-column:1/-1}
 #chan{order:2;grid-column:1}form label.s{order:3;grid-column:2;display:flex;align-items:center;gap:2px}
 .count{order:4;grid-column:3;align-self:center}#moreb{order:5;grid-column:4;display:block;padding:0 12px}
 #text{order:6;grid-column:1;min-width:0}#emo{order:7;grid-column:2/4;font-size:22px}#send{order:8;grid-column:4;padding:0 14px;white-space:nowrap;max-width:46vw;overflow:hidden;text-overflow:ellipsis}
 #rep{width:52px;padding:8px 4px;text-align:center}
 #more{display:none;order:9;grid-column:1/-1;gap:6px;flex-wrap:wrap}#more.open{display:flex}#more button{flex:1 1 40%}#more .chk{flex:1 1 100%;min-height:36px}
 form .err{order:10;grid-column:1/-1}
 .modal .trace{width:96%;max-height:92dvh;overflow:auto}
 #mapcard{padding:10px!important;width:98%!important}
 #mapcard select,#mapcard button{min-height:40px}
}
@media(max-width:380px){.views button{font-size:14px}#send{max-width:40vw}}
</style></head><body>
<header><h1>Mesh SDR</h1><span class="me" id="me"></span><span class="spacer"></span><span class="pill" id="conn">connecting…</span>
<div class="pills"><span class="pill" id="demo" hidden>demo mode - nothing is transmitted</span>
<label class="pill" style="cursor:pointer"><input type="checkbox" id="showann" style="padding:0;vertical-align:-2px"> show announcements</label>
<span class="pill" id="bc" hidden></span>
<span class="pill" id="air" title="">airtime 0.0% / 1 h</span>
<button class="pill" id="mapb" type="button" style="cursor:pointer">🗺 Map</button>
<span class="pill" id="last">no packets yet</span></div></header>
<nav class="views" id="views"><button type="button" data-v="chat" class="on">💬 Chat</button><button type="button" data-v="nodes">📡 Nodes <span id="ncount"></span></button></nav>
<main>
 <section class="card"><h2>Nodes heard <small>click one for a private message (🔑 = its key is known)</small></h2><input id="nsearch" type="search" placeholder="Search nodes (name, short name, id)…" autocomplete="off"><ul id="nodes"></ul><div class="stats" id="stats"></div></section>
 <section class="card"><h2 class="hd">Messages <button type="button" id="clr" title="Clear the chat window">Clear history</button></h2><div class="tabs" id="tabs"></div><div id="log"><div class="empty" id="empty">Waiting for messages…</div></div></section>
 <form id="f">
  <select id="chan" title="Channel"></select>
  <span class="to" id="to"><span id="toname"></span><button type="button" id="toclr" title="Back to broadcast">✕</button></span>
  <span class="to" id="rp"><span id="rpname"></span><button type="button" id="rpclr" title="Cancel reply">✕</button></span>
  <input id="text" autocomplete="off" placeholder="Type a message and press Enter">
  <button type="button" class="emo" id="emo" title="Emoji" style="font-size:20px">😀</button>
  <span class="count" id="count">0/200</span>
  <label class="s" title="Send each packet this many times">×<input id="rep" type="number" min="1" max="6" value="1"></label>
  <button class="primary" id="send">Send</button><button type="button" id="moreb" aria-expanded="false">⋯ More</button><span id="more"><button type="button" id="ni">Send node name</button><button type="button" id="pos">Send position</button><button type="button" id="tr" title="Select a node in the list first">Traceroute</button><label class="chk" title="Encrypt the request with the channel key instead of the node's key. Relays can then add their names to the route. The target may ignore such requests; if no answer comes, use the normal way."><input type="checkbox" id="trch"> via channel</label></span>
  <div class="err" id="err" hidden></div>
 </form>
</main>
<div class="pop" id="pop"></div>
<div class="modal" id="modal"><div id="modalbody"></div></div>
<div class="modal" id="mapm"><div class="card" style="width:min(760px,96%);padding:14px 16px;max-height:94dvh;overflow:auto" id="mapcard"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:6px"><h2 style="margin:0">Node map <small id="mapnote"></small></h2><span style="display:flex;gap:4px;align-items:center"><select id="maplayer" title="Map background"><option value="gray">Gray map (Esri)</option><option value="osm">Streets (OpenStreetMap)</option><option value="off">Offline (no map)</option></select><button id="mapin" type="button" title="Zoom in">＋</button><button id="mapout" type="button" title="Zoom out">－</button><button id="maprst" type="button" title="Fit all nodes">Reset</button><button id="mapx" type="button" style="border:0;background:none;font-size:18px;color:var(--ink)">✕</button></span></div><canvas id="mapcv" width="900" height="640" style="width:100%;height:auto;display:block;border:1px solid var(--line);border-radius:10px;background:var(--bg);touch-action:none"></canvas><div id="mapinfo" style="margin-top:8px;font-size:14px;color:var(--mute);min-height:20px;white-space:pre-line">Scroll or use + / − to zoom, drag to move, click a node for details.</div></div></div>
<script>
let TOKEN="",ME=null;const $=id=>document.getElementById(id);
const log=$("log"),nodes=new Map(),msgs=new Map();let TO=null;const COL={direct:"#9b6bff"};const chCol=n=>COL[n]||"#8a93a0";
const hh=t=>new Date(t*1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"});
function ago(t){const s=Math.max(0,Date.now()/1000-t);if(s<60)return Math.floor(s)+"s";if(s<3600)return Math.floor(s/60)+"m";if(s<86400)return Math.floor(s/3600)+"h";return Math.floor(s/86400)+"d"}
function el(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!==undefined)e.textContent=txt;return e}
const EMO="😀 😃 😄 😁 😆 😅 😂 🤣 🙂 😉 😊 😍 😘 😎 🤔 😐 😢 😭 😡 😮 🙏 👍 👎 👏 🙌 💪 👋 ✌️ ❤️ 💔 🔥 ⭐ ✅ ❌ ⚠️ 📡 📻 🛰️ 📍 🏔️ ❄️ ☀️ 🌧️ ☕ 🍺 🎉 💯".split(" ");
const REACT=["👍","❤️","😂","😮","😢","🙏"];let REPLY=null;
function showPop(items,anchor,pick){const p=$("pop");p.replaceChildren();
  items.forEach(x=>{const b=el("button","",x);b.type="button";b.onclick=e=>{e.stopPropagation();p.classList.remove("on");pick(x)};p.append(b)});
  p.classList.add("on");const r=anchor.getBoundingClientRect();p.style.left=Math.max(8,Math.min(r.left,innerWidth-p.offsetWidth-8))+"px";
  let top=r.top-p.offsetHeight-6;if(top<8)top=r.bottom+6;p.style.top=top+"px"}
document.addEventListener("click",()=>$("pop").classList.remove("on"));
function renderReacts(id,list){const d=msgs.get(id);if(!d)return;let box=d.querySelector(".reacts");
  if(!box){box=el("div","reacts");d.append(box)}box.replaceChildren();const g=new Map();
  (list||[]).forEach(r=>{const x=g.get(r.e)||[];x.push(r.name);g.set(r.e,x)});
  g.forEach((names,e)=>{const c=el("span","react",e+(names.length>1?" "+names.length:""));c.title=names.join(", ");box.append(c)})}
function setReply(m){REPLY=m;const on=!!m;$("rp").className="to"+(on?" on":"");
  $("rpname").textContent=on?"↩ "+(m.dir==="out"?"You":m.name)+": "+m.text.slice(0,40):"";
  if(on){if(m.private&&m.frm!==undefined)setTo(m.frm);else if(COL[m.channel]&&m.channel!=="direct"){$("chan").value=m.channel;chanColor()}$("text").focus()}}
let TAB="all",LOADING=false,HC=0;const UNREAD={};
document.addEventListener("visibilitychange",()=>{if(!document.hidden){HC=0;buildTabs(CHS)}});
const tabKey=ch=>ch==="traceroute"?"direct":ch;
const showsIn=(tab,ch)=>tab==="all"||(tab==="direct"?(ch==="direct"||ch==="traceroute"):ch===tab);
const FAV0=(document.querySelector('link[rel=icon]')||{}).href||"";let FAVSVG=null,FAVT=null,FAVN=-1;
try{FAVSVG=decodeURIComponent(FAV0.slice(FAV0.indexOf(",")+1))}catch(e){}
function favSet(h){const o=document.querySelector('link[rel=icon]'),l=document.createElement("link");l.rel="icon";l.type="image/svg+xml";l.href=h;if(o)o.remove();document.head.append(l)}
function setFav(n){                                       // the browser-tab icon shows a red badge (blinking) while messages are unread
  if(n===FAVN||!FAVSVG)return;FAVN=n;if(FAVT){clearInterval(FAVT);FAVT=null}
  if(!n){favSet(FAV0);return}
  const svg=FAVSVG.replace("</svg>","<circle cx='47' cy='17' r='16' fill='#e5484d' stroke='#fff' stroke-width='3'/><text x='47' y='24' font-size='21' font-weight='700' text-anchor='middle' fill='#fff' font-family='sans-serif'>"+(n>9?"9+":n)+"</text></svg>"),bh="data:image/svg+xml,"+encodeURIComponent(svg);
  favSet(bh);if(matchMedia("(prefers-reduced-motion: reduce)").matches)return;
  let on=true;FAVT=setInterval(()=>{on=!on;favSet(on?bh:FAV0)},700)}
function tabName(k){return k==="all"?"All":k==="direct"?"Private":k==="traces"?"Traces":k}
function clrLabel(){const b=$("clr");if(!b)return;b.textContent=TAB==="all"?"Clear all":"Clear "+tabName(TAB);b.title=TAB==="all"?"Clear the messages of every tab":"Clear only the messages of the "+tabName(TAB)+" tab"}
function buildTabs(channels){clrLabel();const t=$("tabs");t.replaceChildren();
  const defs=[["all","All","#8a93a0"],...channels.map(c=>[c.name,c.name,c.color]),["direct","Private","#9b6bff"],["traces","Traces","#e0883e"]];
  defs.forEach(([k,label,col])=>{const b=el("button","tab"+(k===TAB?" on":"")+(UNREAD[k]&&k!==TAB?" unread":""),label);b.type="button";b.dataset.k=k;b.style.setProperty("--tc",col);
    if(UNREAD[k]){b.append(el("span","n",String(UNREAD[k])))}b.onclick=()=>setTab(k);t.append(b)});
  const tot=Math.max(HC,Object.entries(UNREAD).filter(([k])=>k!=="all").reduce((a,[k,v])=>a+(v||0),0));document.title=(tot?"("+tot+") ":"")+"Mesh SDR";setFav(tot)}
function setTab(k,keep){TAB=k;UNREAD[k]=0;if(!keep){try{localStorage.setItem("tab",k)}catch(e){}}
  msgs.forEach(d=>{d.hidden=!showsIn(TAB,d.dataset.ch||"")});
  buildTabs(CHS);if(COL[k]&&k!=="direct"){$("chan").value=k;chanColor()}log.scrollTop=log.scrollHeight}
let CHS=[];
let BEACON=null;
function showBeacon(){const p=$("bc");if(!BEACON||!BEACON.hours||!BEACON.next){p.hidden=true;return}
  const s=Math.max(0,BEACON.next-Date.now()/1000);p.hidden=false;
  p.textContent="auto node info in "+(s>=3600?Math.floor(s/3600)+"h "+Math.floor(s%3600/60)+"m":s>=60?Math.floor(s/60)+" min":"under a minute");
  p.title="Node info (and position) are sent automatically every "+BEACON.hours+" h"}
setInterval(showBeacon,30000);
let TRWAIT=false;
const dbs=v=>v===null||v===undefined?"? dB":(+v.toFixed(2))+" dB";
function nodeRows(box,nodes,tx,rx,lab="TX "){nodes.forEach((n,i)=>{
  const nd=el("div","nd");nd.append(el("span","badge "+(i===0?"b-src":i===nodes.length-1?"b-dst":"b-hop"),i===0?"Source":i===nodes.length-1?"Destination":"Hop "+i),el("span","",n));box.append(nd);
  if(i<nodes.length-1){const lk=el("div","lk");lk.append(el("span","","↓"));
    if(tx)lk.append(el("span","tx","→ "+lab+dbs(tx[i])));if(rx)lk.append(el("span","rx","← RX "+dbs(rx[i])));box.append(lk)}})}
function traceCard(t){const c=el("div","trace");c.append(el("h3","","Traceroute: "+t.me+" → "+t.to),el("div","sub",t.summary));
  if(t.sym)nodeRows(c,t.nodes,t.tx,t.rx);
  else{c.append(el("h4","","Towards"));nodeRows(c,t.fwd.nodes,t.fwd.snr,null);c.append(el("h4","","Back"));
    nodeRows(c,t.back.nodes,t.back.snr,null,"")}
  return c}
function showTrace(t){const x=el("button","x","✕");x.type="button";x.onclick=()=>$("modal").classList.remove("on");
  const c=traceCard(t);c.prepend(x);$("modalbody").replaceChildren(c);$("modal").classList.add("on")}
const SPK="▁▂▃▄▅▆▇█";
function spark(h){return h.slice(-12).map(v=>SPK[Math.max(0,Math.min(7,Math.round((v+15)/30*7)))]).join("")}
function haversine(a,b,c,d){const R=6371,p=Math.PI/180,dl=(c-a)*p,dn=(d-b)*p,x=Math.sin(dl/2)**2+Math.cos(a*p)*Math.cos(c*p)*Math.sin(dn/2)**2;return 2*R*Math.asin(Math.sqrt(x))}
function bearing(a,b,c,d){const p=Math.PI/180,y=Math.sin((d-b)*p)*Math.cos(c*p),x=Math.cos(a*p)*Math.sin(c*p)-Math.sin(a*p)*Math.cos(c*p)*Math.cos((d-b)*p);return (Math.atan2(y,x)/p+360)%360}
const DIRS=["N","NE","E","SE","S","SW","W","NW"];function compass(b){return DIRS[Math.round(b/45)%8]}
function fmtKm(k){return k<1?Math.round(k*1000)+" m":k.toFixed(k<10?1:0)+" km"}
function hasPos(){return ME&&typeof ME.lat==="number"&&typeof ME.lon==="number"}
function hasLoc(n){return typeof n.lat==="number"&&typeof n.lon==="number"}
let MAPPTS=[],HOV=null,MV=null,MSEL=null,MAPDIM=null,MAPRAF=0,TILES=new Map(),TILEOK=0,TILEBAD=0,MLAYER="gray";
try{MLAYER=localStorage.getItem("maplayer")||"gray"}catch(e){}
const LAYERS={
  gray:{max:16,url:(z,x,y,d)=>"https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_"+(d?"Dark":"Light")+"_Gray_Base/MapServer/tile/"+z+"/"+y+"/"+x,att:"Tiles © Esri — Source: Esri, DeLorme, HERE, and other contributors"},
  osm:{max:19,url:(z,x,y)=>"https://tile.openstreetmap.org/"+z+"/"+x+"/"+y+".png",att:"© OpenStreetMap contributors"},
  off:{max:0}};
function isDark(){const t=document.documentElement.getAttribute("data-theme");return t?t==="dark":matchMedia("(prefers-color-scheme: dark)").matches}
const WX=(lon,Z)=>(lon+180)/360*256*2**Z;
const WY=(lat,Z)=>{const s=Math.sin(Math.max(-85.05,Math.min(85.05,lat))*Math.PI/180);return (0.5-Math.log((1+s)/(1-s))/(4*Math.PI))*256*2**Z};
const UNLON=(x,Z)=>x/(256*2**Z)*360-180;
const UNLAT=(y,Z)=>{const n=Math.PI-2*Math.PI*y/(256*2**Z);return 180/Math.PI*Math.atan(Math.sinh(n))};
function mapRedraw(){if(!MAPRAF)MAPRAF=requestAnimationFrame(()=>{MAPRAF=0;if($("mapm").classList.contains("on"))drawMap()})}
function getTile(url){let t=TILES.get(url);if(t)return t;
  t={img:new Image(),ok:false};t.img.onload=()=>{t.ok=true;TILEOK++;mapRedraw()};
  t.img.onerror=()=>{TILEBAD++;if(!TILEOK&&TILEBAD>=6&&MLAYER!=="off"){MLAYER="off";$("maplayer").value="off";
    $("mapinfo").textContent="Map tiles could not be loaded (no internet, or blocked). Showing the offline view.";mapRedraw()}};
  t.img.src=url;TILES.set(url,t);if(TILES.size>500)TILES.delete(TILES.keys().next().value);return t}
function mapFit(list,W,H){const pts=list.map(n=>[n.lat,n.lon]);if(hasPos())pts.push([ME.lat,ME.lon]);
  const xs=pts.map(p=>WX(p[1],0)),ys=pts.map(p=>WY(p[0],0)),x0=Math.min(...xs),x1=Math.max(...xs),y0=Math.min(...ys),y1=Math.max(...ys);
  const Z=Math.max(1,Math.min(14,Math.log2(Math.min((W-140)/Math.max(x1-x0,1e-9),(H-140)/Math.max(y1-y0,1e-9)))));
  MV={Z,lat:UNLAT((y0+y1)/2,0),lon:UNLON((x0+x1)/2,0)}}
function drawMap(){
  const cv=$("mapcv"),g=cv.getContext("2d"),W=cv.width,H=cv.height,cs=getComputedStyle(document.documentElement);
  const V=n=>cs.getPropertyValue(n).trim(),ink=V("--ink"),mute=V("--mute"),line=V("--line"),acc=V("--accent"),bg=V("--bg"),dark=isDark();
  g.clearRect(0,0,W,H);g.font="15px system-ui,sans-serif";g.textBaseline="middle";
  const list=[...nodes.values()].filter(hasLoc),own=hasPos();
  $("mapnote").textContent="("+list.length+" of "+nodes.size+" nodes sent a position)";
  MAPPTS=[];g.fillStyle=bg;g.fillRect(0,0,W,H);
  if(!list.length&&!own){g.fillStyle=mute;g.textAlign="center";g.fillText("No node has sent a position yet.",W/2,H/2);return}
  if(!MV)mapFit(list,W,H);
  const Z=MV.Z,cx=WX(MV.lon,Z),cy=WY(MV.lat,Z),SX=lon=>W/2+WX(lon,Z)-cx,SY=lat=>H/2+WY(lat,Z)-cy;
  MAPDIM={W,H};const L=LAYERS[MLAYER]||LAYERS.off;
  if(L.max){const tz=Math.min(L.max,Math.max(0,Math.round(Z))),ts=256*2**(Z-tz),n=2**tz;
    for(let i=Math.floor((cx-W/2)/ts);i<=Math.floor((cx+W/2)/ts);i++)for(let j=Math.floor((cy-H/2)/ts);j<=Math.floor((cy+H/2)/ts);j++){
      if(j<0||j>=n)continue;const t=getTile(L.url(tz,((i%n)+n)%n,j,dark));
      if(t.ok)g.drawImage(t.img,Math.round(W/2+i*ts-cx),Math.round(H/2+j*ts-cy),Math.ceil(ts)+1,Math.ceil(ts)+1)}}
  const mpp=40075016.686*Math.cos(MV.lat*Math.PI/180)/(256*2**Z);                        // metres per pixel
  if(!L.max&&own){const ox=SX(ME.lon),oy=SY(ME.lat),steps=[0.05,0.1,0.25,0.5,1,2,5,10,20,50,100,200,500,1000,2000],step=steps.find(t=>t*1000/mpp>=70)||2000;
    g.strokeStyle=line;g.fillStyle=mute;g.lineWidth=1;g.textAlign="left";
    for(let r=step;r*1000/mpp<Math.max(W,H)*1.3;r+=step){g.beginPath();g.arc(ox,oy,r*1000/mpp,0,7);g.stroke();if(oy-r*1000/mpp>8&&oy-r*1000/mpp<H-4&&ox>0&&ox<W)g.fillText(fmtKm(r),ox+4,oy-r*1000/mpp+10)}
    g.beginPath();g.moveTo(0,oy);g.lineTo(W,oy);g.moveTo(ox,0);g.lineTo(ox,H);g.stroke()}
  const halo=dark||!L.max?(L.max?"#111":bg):"#fff",txt=L.max?(dark?"#f1f1f1":"#1b1f24"):ink;
  const now=Date.now()/1000,placed=[],pts=list.map(n=>({n,X:SX(n.lon),Y:SY(n.lat)}));
  pts.sort((a,b)=>((b.n.pos_t||b.n.last||0)-(a.n.pos_t||a.n.last||0)));
  g.lineJoin="round";
  pts.forEach(p=>{if(p.X<-20||p.X>W+20||p.Y<-20||p.Y>H+20)return;
    const age=now-(p.n.pos_t||p.n.last||0);g.globalAlpha=age<900?1:age<7200?.8:.55;
    g.fillStyle=acc;g.strokeStyle=L.max?"#fff":ink;g.lineWidth=2;g.beginPath();g.arc(p.X,p.Y,p.n===MSEL||p.n===HOV?9:6,0,7);g.fill();g.stroke();if(p.n===HOV){g.lineWidth=2;g.strokeStyle=acc;g.beginPath();g.arc(p.X,p.Y,14,0,7);g.stroke()}
    const t=p.n.short||p.n.name||p.n.id_hex,tw=g.measureText(t).width,right=p.X<=W-tw-20,lx=right?p.X+11:p.X-11-tw,box=[lx-2,p.Y-9,lx+tw+2,p.Y+9];
    if(!placed.some(b=>box[0]<b[2]&&box[2]>b[0]&&box[1]<b[3]&&box[3]>b[1])){placed.push(box);g.textAlign="left";g.lineWidth=3.5;g.strokeStyle=halo;g.strokeText(t,lx,p.Y);g.fillStyle=txt;g.fillText(t,lx,p.Y)}
    g.globalAlpha=1;MAPPTS.push({X:p.X,Y:p.Y,n:p.n})});
  if(own){const ox=SX(ME.lon),oy=SY(ME.lat);g.fillStyle="#f2c94c";g.strokeStyle=L.max?"#222":ink;g.lineWidth=2.5;g.beginPath();g.arc(ox,oy,8,0,7);g.fill();g.stroke()}
  // scale bar
  const sb=[10,20,50,100,200,500,1000,2000,5000,10000,20000,50000,100000,200000,500000,1000000],len=sb.filter(m=>m/mpp<=170).pop()||10,px=len/mpp;
  g.lineWidth=3;g.strokeStyle=L.max?(dark?"#eee":"#222"):mute;g.beginPath();g.moveTo(14,H-16);g.lineTo(14+px,H-16);g.moveTo(14,H-21);g.lineTo(14,H-11);g.moveTo(14+px,H-21);g.lineTo(14+px,H-11);g.stroke();
  g.fillStyle=L.max?(dark?"#eee":"#222"):mute;g.textAlign="left";g.fillText(len>=1000?(len/1000)+" km":len+" m",20+px,H-16);
  if(L.max){g.font="11px system-ui,sans-serif";g.textAlign="right";const tw=g.measureText(L.att).width;g.fillStyle=dark?"rgba(0,0,0,.55)":"rgba(255,255,255,.75)";g.fillRect(W-tw-14,H-18,tw+14,18);g.fillStyle=dark?"#ddd":"#333";g.fillText(L.att,W-6,H-9)}
}
function mapZoom(dz,mx,my){if(!MV||!MAPDIM)return;const {W,H}=MAPDIM,Z=MV.Z,nz=Math.max(1,Math.min(19,Z+dz));if(nz===Z)return;
  const px=WX(MV.lon,Z)+(mx-W/2),py=WY(MV.lat,Z)+(my-H/2),k=2**(nz-Z),ncx=px*k-(mx-W/2),ncy=py*k-(my-H/2);
  MV={Z:nz,lat:UNLAT(ncy,nz),lon:UNLON(ncx,nz)};drawMap()}
function mapPos(e){const r=$("mapcv").getBoundingClientRect(),k=$("mapcv").width/r.width;return [(e.clientX-r.left)*k,(e.clientY-r.top)*k]}
function mapInfo(n){let t=(n.name||n.id_hex)+(n.short?" ("+n.short+")":"");
  if(hasPos()){const d=haversine(ME.lat,ME.lon,n.lat,n.lon);t+=" · "+fmtKm(d)+" "+compass(bearing(ME.lat,ME.lon,n.lat,n.lon))}
  t+=" · "+n.lat.toFixed(4)+", "+n.lon.toFixed(4);if(typeof n.alt==="number")t+=" · "+n.alt+" m";
  if(typeof n.hops==="number")t+=" · "+(n.hops===0?"direct":n.hops+" hop"+(n.hops>1?"s":""));
  if(typeof n.snr==="number")t+=" · SNR "+n.snr.toFixed(1)+" dB";return t}
const MAPHINT="Scroll or use + / − to zoom, drag to move, hover or click a node for details.";
$("maplayer").value=LAYERS[MLAYER]?MLAYER:"gray";
$("maplayer").onchange=()=>{MLAYER=$("maplayer").value;try{localStorage.setItem("maplayer",MLAYER)}catch(e){};TILEBAD=0;$("mapinfo").textContent=MAPHINT;drawMap()};
$("mapb").onclick=()=>{$("mapm").classList.add("on");MV=null;MSEL=null;TILEBAD=0;$("mapinfo").textContent=MAPHINT;drawMap()};
$("mapx").onclick=()=>$("mapm").classList.remove("on");
$("mapm").addEventListener("click",e=>{if(e.target===$("mapm")){$("mapm").classList.remove("on");TIP.hidden=true;HOV=null}});
$("mapin").onclick=()=>mapZoom(1,$("mapcv").width/2,$("mapcv").height/2);
$("mapout").onclick=()=>mapZoom(-1,$("mapcv").width/2,$("mapcv").height/2);
$("maprst").onclick=()=>{MV=null;MSEL=null;$("mapinfo").textContent=MAPHINT;drawMap()};
$("mapcv").addEventListener("wheel",e=>{e.preventDefault();const [x,y]=mapPos(e);mapZoom(e.deltaY<0?0.4:-0.4,x,y)},{passive:false});
$("mapcv").addEventListener("dblclick",e=>{const [x,y]=mapPos(e);mapZoom(1,x,y)});
let DRAG=null;const PTR=new Map();let PINCH=null;
$("mapcv").addEventListener("pointerdown",e=>{if(!MV)return;$("mapcv").setPointerCapture(e.pointerId);PTR.set(e.pointerId,[e.clientX,e.clientY]);
  if(PTR.size===1){DRAG={x:e.clientX,y:e.clientY,cx:WX(MV.lon,MV.Z),cy:WY(MV.lat,MV.Z),Z:MV.Z,moved:false};$("mapcv").style.cursor="grabbing"}
  else if(PTR.size===2){const [a,b]=[...PTR.values()];PINCH={d:Math.hypot(a[0]-b[0],a[1]-b[1])||1};if(DRAG)DRAG.moved=true}});
$("mapcv").addEventListener("pointermove",e=>{if(!PTR.has(e.pointerId))return;PTR.set(e.pointerId,[e.clientX,e.clientY]);
  if(PTR.size>=2&&PINCH){const [a,b]=[...PTR.values()],d=Math.hypot(a[0]-b[0],a[1]-b[1])||1,r=$("mapcv").getBoundingClientRect(),k=$("mapcv").width/r.width;
    const mx=((a[0]+b[0])/2-r.left)*k,my=((a[1]+b[1])/2-r.top)*k;mapZoom(Math.log2(d/PINCH.d),mx,my);PINCH.d=d;
    if(DRAG){DRAG.moved=true;DRAG.x=(a[0]+b[0])/2;DRAG.y=(a[1]+b[1])/2;DRAG.cx=WX(MV.lon,MV.Z);DRAG.cy=WY(MV.lat,MV.Z);DRAG.Z=MV.Z}return}
  if(!DRAG||PTR.size!==1)return;const r=$("mapcv").getBoundingClientRect(),k=$("mapcv").width/r.width,dx=(e.clientX-DRAG.x)*k,dy=(e.clientY-DRAG.y)*k;
  if(Math.abs(dx)+Math.abs(dy)>(e.pointerType==="touch"?10:4))DRAG.moved=true;if(DRAG.moved){MV={Z:DRAG.Z,lat:UNLAT(DRAG.cy-dy,DRAG.Z),lon:UNLON(DRAG.cx-dx,DRAG.Z)};drawMap()}});
const ptrEnd=e=>{PTR.delete(e.pointerId);if(PTR.size<2)PINCH=null;
  if(PTR.size===1&&DRAG){const [p]=[...PTR.values()];DRAG.x=p[0];DRAG.y=p[1];DRAG.cx=WX(MV.lon,MV.Z);DRAG.cy=WY(MV.lat,MV.Z);DRAG.Z=MV.Z;DRAG.moved=true}
  if(!PTR.size){$("mapcv").style.cursor="grab";setTimeout(()=>{DRAG=null},0)}};
$("mapcv").addEventListener("pointerup",ptrEnd);$("mapcv").addEventListener("pointercancel",ptrEnd);
$("mapcv").style.cursor="grab";
// ---- hover: long name tooltip + pointer cursor over a node (mouse only)
const TIP=el("div");TIP.id="maptip";TIP.hidden=true;document.body.appendChild(TIP);
function tipHide(){TIP.hidden=true;if(HOV){HOV=null;if($("mapm").classList.contains("on"))drawMap()}if(!PTR.size)$("mapcv").style.cursor="grab"}
function tipBlock(n){const d=el("div","tb"),t=el("div");t.append(el("b","",n.name||n.id_hex));d.append(t);
  const ids=[];if(n.short)ids.push(n.short);ids.push("!"+(n.id_hex||"").replace(/^!/,""));d.append(el("div","m",ids.join(" · ")));
  const bits=[];if(hasPos()){bits.push(fmtKm(haversine(ME.lat,ME.lon,n.lat,n.lon))+" "+compass(bearing(ME.lat,ME.lon,n.lat,n.lon)))}
  if(typeof n.hops==="number")bits.push(n.hops===0?"direct":n.hops+" hop"+(n.hops>1?"s":""));if(typeof n.snr==="number")bits.push("SNR "+n.snr.toFixed(1)+" dB");
  if(bits.length)d.append(el("div","",bits.join(" · ")));
  const pos=n.lat.toFixed(4)+", "+n.lon.toFixed(4)+(typeof n.alt==="number"?" · "+n.alt+" m":"");d.append(el("div","m","📍 "+pos+(n.last?" · heard "+ago(n.last)+" ago":"")));
  return d}
$("mapcv").addEventListener("pointermove",e=>{if(e.pointerType!=="mouse"||PTR.size||!MV)return;
  const [x,y]=mapPos(e),near=MAPPTS.map(p=>({p,d:Math.hypot(p.X-x,p.Y-y)})).filter(o=>o.d<14).sort((a,b)=>a.d-b.d);
  if(!near.length){tipHide();return}
  $("mapcv").style.cursor="pointer";const first=near[0].p.n;if(HOV!==first){HOV=first;drawMap()}
  TIP.replaceChildren(tipBlock(first));if(near.length>1)TIP.append(el("div","m","+ "+(near.length-1)+" more here - zoom in"));
  TIP.hidden=false;const w=TIP.offsetWidth,h=TIP.offsetHeight;let tx=e.clientX+16,ty=e.clientY+16;
  if(tx+w>innerWidth-6)tx=e.clientX-w-12;if(ty+h>innerHeight-6)ty=e.clientY-h-12;TIP.style.left=Math.max(6,tx)+"px";TIP.style.top=Math.max(6,ty)+"px"});
$("mapcv").addEventListener("pointerleave",()=>{if(!PTR.size)tipHide()});
$("mapcv").addEventListener("pointerdown",()=>{TIP.hidden=true});
$("mapcv").addEventListener("wheel",()=>{TIP.hidden=true},{passive:true});
document.addEventListener("keydown",e=>{if(e.key==="Escape")TIP.hidden=true});
$("mapcv").addEventListener("click",e=>{if(DRAG&&DRAG.moved)return;const [x,y]=mapPos(e);
  const near=MAPPTS.map(p=>({p,d:Math.hypot(p.X-x,p.Y-y)})).filter(o=>o.d<16).sort((a,b)=>a.d-b.d);
  MSEL=near.length?near[0].p.n:null;
  $("mapinfo").textContent=near.length?near.slice(0,6).map(o=>mapInfo(o.p.n)).join("\n")+(near.length>6?"\n… and "+(near.length-6)+" more, zoom in":""):MAPHINT;drawMap()});
function snrEl(v){const c=v>=0?"g":v>=-8?"y":"r";return Object.assign(el("span","snr "+c,"SNR "+v.toFixed(1)+" dB"),{title:"Estimated signal-to-noise ratio of this packet (about ±2 dB, not calibrated)"})}
function addMsg(m){
  $("empty")&&$("empty").remove();
  const atEnd=log.scrollHeight-log.scrollTop-log.clientHeight<60;let d;
  if(m.trace){d=traceCard(m.trace);if(TRWAIT){TRWAIT=false;showTrace(m.trace)}}
  else if(m.dir==="sys"){d=el("div","sys"+(m.ann?" ann":""),hh(m.ts)+"  ["+(m.channel==="traces"?"Traces":m.channel)+"]  "+m.text)}
  else{d=el("div","msg"+(m.dir==="out"?" out":""));d.style.borderLeft="5px solid "+chCol(m.channel);const meta=el("div","meta");
    meta.append(el("b","",m.dir==="out"?"You":m.name),el("span","",hh(m.ts)),Object.assign(el("span","tag",m.channel),{style:"color:"+chCol(m.channel)+";border-color:"+chCol(m.channel)+";font-weight:600"}));
    if(m.dir==="in"){meta.append(el("span","",m.hops===0?"direct":m.hops+" hop"+(m.hops>1?"s":"")));if(typeof m.snr==="number")meta.append(snrEl(m.snr));if(m.private)meta.append(el("span","tag priv","private to you"));else if(m.to)meta.append(el("span","","→ "+m.to))}
    if(m.dir==="out"&&m.to)meta.append(el("span","tag priv","private → "+m.to));
    if(m.dir==="out"&&m.repeat>1)meta.append(el("span","","×"+m.repeat));
    const a=el("span","ack");a.id="ack"+m.id;if(m.acked){a.textContent="✓ relayed"}meta.append(a);
    if(m.pid){const acts=el("span","acts"),rb=el("button","","↩"),eb=el("button","","😊");rb.type=eb.type="button";rb.title="Reply";eb.title="React";
      rb.onclick=e=>{e.stopPropagation();setReply(m)};
      eb.onclick=e=>{e.stopPropagation();showPop(REACT,eb,x=>post("react",{pid:m.pid,emoji:x}))};acts.append(rb,eb);meta.append(acts)}
    d.append(meta);
    if(m.reply){const q=el("div","quote");if(m.reply.name){q.append(el("b","",m.reply.name+": "),document.createTextNode(m.reply.text))}else q.append("↩ an earlier message");
      q.onclick=()=>{const t=msgs.get(m.reply.eid);if(t){t.scrollIntoView({block:"center",behavior:"smooth"});t.classList.add("flash");setTimeout(()=>t.classList.remove("flash"),1500)}};d.append(q)}
    d.append(el("div","",m.text))}
  d.dataset.ch=m.channel||"";const vis=showsIn(TAB,d.dataset.ch);d.hidden=!vis;
  msgs.set(m.id,d);log.append(d);if(m.reactions)renderReacts(m.id,m.reactions);
  if(!vis&&!LOADING&&!m.ann&&m.dir!=="out"&&m.dir!=="sys"||(!vis&&!LOADING&&(m.trace||m.channel==="traces"))){const k=tabKey(d.dataset.ch);UNREAD[k]=(UNREAD[k]||0)+1;buildTabs(CHS)}
  if(document.hidden&&!LOADING&&!m.ann&&m.dir==="in"){HC++;buildTabs(CHS)}
  if(vis&&(atEnd||m.dir==="out"))log.scrollTop=log.scrollHeight}
function inkOn(hex){const h=(hex||"").replace("#","");if(h.length!==6)return "#fff";const c=[0,2,4].map(i=>parseInt(h.slice(i,i+2),16)/255).map(v=>v<=.03928?v/12.92:((v+.055)/1.055)**2.4);
  return 0.2126*c[0]+0.7152*c[1]+0.0722*c[2]>0.4?"#111":"#fff"}
function sendLabel(){                                   // the Send button and message box show where the message will go
  const n=TO!==null?nodes.get(TO):null,col=n?"#9b6bff":chCol($("chan").value),b=$("send"),t=$("text");
  b.textContent=isMobile()?(n?"Send → "+(n.name||n.id_hex).slice(0,10):"Send"):n?"Send private → "+(n.name||n.id_hex).slice(0,18):"Send to "+$("chan").value;
  b.style.background=col;b.style.borderColor=col;b.style.color=inkOn(col);
  t.style.borderColor=col;t.style.boxShadow="0 0 0 1px "+col;
  t.placeholder=n?"Private message to "+(n.name||n.id_hex):"Message to "+$("chan").value+"…"}
function chanColor(){$("chan").style.borderColor=$("chan").style.color=chCol($("chan").value);sendLabel()}
const isMobile=()=>matchMedia("(max-width:760px)").matches;
function setView(v){document.body.dataset.view=v;document.querySelectorAll("#views button").forEach(b=>b.classList.toggle("on",b.dataset.v===v));
  try{sessionStorage.setItem("view",v)}catch(e){}if(v==="chat"){log.scrollTop=log.scrollHeight}}
document.querySelectorAll("#views button").forEach(b=>b.onclick=()=>setView(b.dataset.v));
{let v="chat";try{v=sessionStorage.getItem("view")||"chat"}catch(e){}setView(v==="nodes"?"nodes":"chat")}
$("moreb").onclick=()=>{const o=$("more").classList.toggle("open");$("moreb").setAttribute("aria-expanded",o);$("moreb").textContent=o?"⋯ Less":"⋯ More"};
function setTo(id){TO=id;const n=id!==null?nodes.get(id):null;$("to").className="to"+(n?" on":"");
  $("toname").textContent=n?"private → "+(n.name||n.id_hex):"";sendLabel();renderNodes();if(!isMobile())$("text").focus()}
function renderNodes(){
  const ul=$("nodes");ul.replaceChildren();$("ncount").textContent=nodes.size?"("+nodes.size+")":"";
  const q=$("nsearch").value.trim().toLowerCase();
  [...nodes.values()].filter(n=>!q||((n.name||"")+" "+(n.short||"")+" "+n.id_hex).toLowerCase().includes(q)).sort((a,b)=>b.last-a.last).forEach(n=>{
    const li=el("li",n.id===TO?"sel":"");li.onclick=()=>{setTo(n.id===TO?null:n.id);if(isMobile()&&n.id===TO)setView("chat")};li.append(el("span","n",(n.has_key?"🔑 ":"")+(n.name||n.id_hex)),el("span","r",ago(n.last)+" ago"));
    li.append(el("span","s",(n.short?n.short+" · ":"")+n.id_hex),el("span","r",(n.hops===null?"":n.hops===0?"direct":n.hops+" hop"+(n.hops>1?"s":""))));
    const ex=el("span","s");ex.style.gridColumn="1 / -1";const bits=[];
    if(typeof n.snr==="number"){const sp=snrEl(n.snr);sp.textContent="SNR "+n.snr.toFixed(1)+(n.snr_hist&&n.snr_hist.length>1?" "+spark(n.snr_hist):"");sp.title="Last SNR, with the trend of the last packets. Estimate, about ±2 dB.";ex.append(sp)}
    if(typeof n.batt==="number")bits.push(n.batt>100?"🔌 powered":"🔋 "+n.batt+"%"+(typeof n.volt==="number"?" "+n.volt.toFixed(2)+" V":""));
    if(typeof n.temp==="number")bits.push("🌡 "+n.temp.toFixed(1)+" °C");
    if(hasLoc(n)&&hasPos())bits.push("📍 "+fmtKm(haversine(ME.lat,ME.lon,n.lat,n.lon))+" "+compass(bearing(ME.lat,ME.lon,n.lat,n.lon)));else if(hasLoc(n))bits.push("📍");
    if(bits.length)ex.append((ex.childNodes.length?"  ·  ":"")+bits.join("  ·  "));
    if(ex.childNodes.length)li.append(ex);ul.append(li)})}
function setAir(a){const p=$("air");if(!a)return;p.textContent="airtime "+a.pct.toFixed(a.pct<0.1?3:a.pct<1?2:1)+"% / 1 h";p.className="pill"+(a.pct>=10?" bad":a.pct>=7?" warn":a.n?" ok":"");
  p.title=a.n+" transmissions, "+a.sec+" s on air in the last hour (estimate from packet length). The usual limit in the EU 869.4-869.65 MHz band is 10 % duty cycle."}
function setStats(s){setAir(s.air);
  $("stats").textContent=s.decoded+" decoded · "+s.other+" other channels"+(s.bad?" · "+s.bad+" unreadable":"")+(s.damaged?" · "+s.damaged+" damaged":"")+(s.level===-1?" · SNR: no level stream":s.level>5?" · SNR: level stream stopped":s.snr_why?" · SNR: "+s.snr_why:"")+
    (s.top_other.length?" ("+s.top_other.map(x=>x[0]+"×"+x[1]).join(", ")+")":"");
  $("last").textContent=s.last_rx?"last packet "+ago(s.last_rx)+" ago":"no packets yet";$("last").className="pill"+(s.last_rx&&Date.now()/1000-s.last_rx<600?" ok":"")}
let lastRx=0;setInterval(()=>{renderNodes();if(lastRx)$("last").textContent="last packet "+ago(lastRx)+" ago"},15000);
function connect(){
  const es=new EventSource("events");
  es.onopen=()=>{$("conn").textContent="live";$("conn").className="pill ok"};
  es.onerror=()=>{$("conn").textContent="reconnecting…";$("conn").className="pill bad"};
  es.onmessage=e=>{const d=JSON.parse(e.data);
    if(d.type==="init"){TOKEN=d.token;ME=d.me;$("me").textContent=d.me.name+" ("+d.me.short+") "+d.me.id;$("demo").hidden=!d.demo;
      const c=$("chan");if(!c.options.length){d.channels.forEach(x=>{COL[x.name]=x.color;c.add(new Option(x.name,x.name))});c.value=d.tx_channel;chanColor()}
      CHS=d.channels;BEACON=d.beacon;showBeacon();
      {const w=el("div","empty","Waiting for messages…");w.id="empty";log.replaceChildren(w)}msgs.clear();nodes.clear();
      let saved="all";try{saved=localStorage.getItem("tab")||"all"}catch(e){}
      TAB=(saved==="all"||saved==="direct"||CHS.some(x=>x.name===saved))?saved:"all";LOADING=true;
      d.history.forEach(addMsg);LOADING=false;buildTabs(CHS);if(COL[TAB]&&TAB!=="direct"){$("chan").value=TAB;chanColor()}log.scrollTop=log.scrollHeight;d.nodes.forEach(n=>nodes.set(n.id,n));renderNodes();lastRx=d.stats.last_rx;setStats(d.stats)}
    else if(d.type==="msg")addMsg(d.msg);
    else if(d.type==="node"){nodes.set(d.node.id,d.node);renderNodes()}
    else if(d.type==="ack"){const a=$("ack"+d.id);if(a)a.textContent="✓ relayed"}
    else if(d.type==="beacon"){BEACON={next:d.next,hours:d.hours};showBeacon()}
    else if(d.type==="react")renderReacts(d.id,d.reactions);
    else if(d.type==="clear"){
      if(!d.tab||d.tab==="all"){log.replaceChildren(Object.assign(el("div","empty","History cleared."),{id:"empty"}));msgs.clear();for(const k in UNREAD)UNREAD[k]=0}
      else{for(const [id,m] of [...msgs]){if(showsIn(d.tab,m.dataset.ch||"")){m.remove();msgs.delete(id)}}UNREAD[d.tab]=0;
        if(!msgs.size)log.replaceChildren(Object.assign(el("div","empty","History cleared."),{id:"empty"}))}
      buildTabs(CHS)}
    else if(d.type==="stat"){lastRx=d.stats.last_rx;setStats(d.stats)}}}
async function post(path,body){
  const err=$("err");err.hidden=true;
  try{const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-Mesh-Token":TOKEN},body:JSON.stringify(body)});
    const j=await r.json();if(!j.ok){err.textContent=j.error||"failed";err.hidden=false}return j.ok}
  catch(e){err.textContent="connection problem";err.hidden=false;return false}}
$("text").addEventListener("input",()=>{const n=new TextEncoder().encode($("text").value).length;$("count").textContent=n+"/200";$("count").classList.toggle("over",n>200)});
$("f").addEventListener("submit",async e=>{e.preventDefault();const t=$("text").value.trim();if(!t)return;
  $("send").disabled=true;if(await post("send",{channel:$("chan").value,text:t,repeat:+$("rep").value||1,to:TO!==null?"!"+TO.toString(16).padStart(8,"0"):null,reply_pid:REPLY?REPLY.pid:null})){$("text").value="";$("count").textContent="0/200";$("count").classList.remove("over");setReply(null)}
  $("send").disabled=false;$("text").focus()});
$("ni").addEventListener("click",()=>{if(confirm("Broadcast your node name on '"+$("chan").value+"'?"))post("nodeinfo",{channel:$("chan").value,repeat:+$("rep").value||1})});
try{$("showann").checked=localStorage.getItem("showann")==="1"}catch(e){}
function applyAnn(){document.body.classList.toggle("hide-ann",!$("showann").checked);try{localStorage.setItem("showann",$("showann").checked?"1":"0")}catch(e){};log.scrollTop=log.scrollHeight}
$("showann").addEventListener("change",applyAnn);document.body.classList.toggle("hide-ann",!$("showann").checked);
$("pos").addEventListener("click",()=>{if(confirm("Broadcast your fixed position on '"+$("chan").value+"'?"))post("position",{channel:$("chan").value,repeat:+$("rep").value||1})});
$("chan").addEventListener("change",()=>{chanColor();if(TAB!=="all"&&TAB!=="direct")setTab($("chan").value)});
$("tr").addEventListener("click",()=>{if(TO===null){const e=$("err");e.textContent="Click a node in the list first, then press Traceroute";e.hidden=false;return}post("traceroute",{to:"!"+TO.toString(16).padStart(8,"0"),via_channel:$("trch").checked,channel:$("chan").value}).then(ok=>{TRWAIT=ok})});
$("modal").addEventListener("click",e=>{if(e.target===$("modal"))$("modal").classList.remove("on")});
document.addEventListener("keydown",e=>{if(e.key==="Escape"){$("modal").classList.remove("on");$("mapm").classList.remove("on")}});
$("rpclr").onclick=()=>setReply(null);
$("emo").onclick=e=>{e.stopPropagation();showPop(EMO,$("emo"),x=>{const t=$("text"),a=t.selectionStart??t.value.length,b=t.selectionEnd??a;
  t.value=t.value.slice(0,a)+x+t.value.slice(b);t.focus();t.selectionStart=t.selectionEnd=a+x.length;t.dispatchEvent(new Event("input"))})};
$("nsearch").addEventListener("input",renderNodes);$("nsearch").addEventListener("keydown",e=>{if(e.key==="Escape"){$("nsearch").value="";renderNodes()}});
$("toclr").onclick=()=>setTo(null);
$("clr").onclick=()=>{const all=TAB==="all",nm=tabName(TAB);
  if(confirm(all?"Clear ALL messages in every tab, for everyone viewing this page?":"Clear all messages in the "+nm+" tab, for everyone viewing this page? Other tabs are not touched."))post("clear",{tab:TAB})};
connect();
</script></body></html>"""


_SVG = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='#12151a'/>"
        "<g stroke='#35b27a' stroke-width='3' fill='none' stroke-linecap='round'><path d='M32 34 L16 18 M32 34 L50 20 M32 34 L40 52'/></g>"
        "<g fill='#35b27a'><circle cx='16' cy='18' r='5'/><circle cx='50' cy='20' r='5'/><circle cx='40' cy='52' r='5'/></g>"
        "<circle cx='32' cy='34' r='12' fill='none' stroke='#f2c94c' stroke-opacity='.5' stroke-width='2'/><circle cx='32' cy='34' r='7' fill='#f2c94c'/></svg>")
PAGE = PAGE.replace("%%ICON%%", "data:image/svg+xml," + __import__("urllib.parse").parse.quote(_SVG))


# --------------------------------------------------------------------- http server
class QuietServer(ThreadingHTTPServer):
    """Browsers drop idle connections all the time; do not print a traceback for that."""
    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def make_handler(st, port):
    allowed_hosts = None if st.bind_any else {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass

        def _ok_host(self):
            return allowed_hosts is None or self.headers.get("Host", "") in allowed_hosts

        def _send(self, code, body, ctype="application/json"):
            b = body if isinstance(body, bytes) else body.encode()
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            if not self._ok_host(): return self._send(403, "bad host", "text/plain")
            if self.path in ("/", "/index.html"):
                return self._send(200, PAGE, "text/html; charset=utf-8")
            if self.path == "/events":
                q = queue.Queue()
                self.send_response(200); self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store"); self.send_header("Connection", "keep-alive"); self.end_headers()
                try:
                    with st.lock:
                        st.clients.append(q)
                    self.wfile.write(f"data: {json.dumps(st.snapshot())}\n\n".encode()); self.wfile.flush()
                    while True:
                        try: data = q.get(timeout=15); self.wfile.write(f"data: {data}\n\n".encode())
                        except queue.Empty: self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with st.lock:
                        if q in st.clients: st.clients.remove(q)
                return
            self._send(404, "not found", "text/plain")

        def do_POST(self):
            if not self._ok_host(): return self._send(403, '{"ok":false,"error":"bad host"}')
            if self.headers.get("X-Mesh-Token") != st.token: return self._send(403, '{"ok":false,"error":"bad token - reload the page"}')
            try:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
            except Exception:
                return self._send(400, '{"ok":false,"error":"bad request"}')
            if self.path == "/send":
                res = st.send("text", body.get("channel", ""), body.get("text", ""), body.get("repeat", 1), body.get("to"), body.get("reply_pid"))
            elif self.path == "/traceroute":
                res = st.traceroute(body.get("to"), body.get("channel") if body.get("via_channel") else None)
            elif self.path == "/react":
                res = st.react(body.get("pid"), body.get("emoji"))
            elif self.path == "/clear":
                res = st.clear(body.get("tab"))
            elif self.path == "/position":
                res = st.send("position", body.get("channel", ""), "", body.get("repeat", 1))
            elif self.path == "/nodeinfo":
                res = st.send("nodeinfo", body.get("channel", ""), "", body.get("repeat", 1))
            else:
                return self._send(404, '{"ok":false}')
            self._send(200, json.dumps(res))
    return H


def main():
    ap = argparse.ArgumentParser(description="Browser interface for the Meshtastic SDR client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--demo", action="store_true", help="simulated traffic, nothing is transmitted")
    a = ap.parse_args()
    cfg = mesh.load_config()
    if a.demo and cfg.get("lat") is None: cfg["lat"], cfg["lon"] = 44.8176, 20.4569
    st = State(cfg, a.demo)
    st.bind_any = a.host not in ("127.0.0.1", "localhost")
    threading.Thread(target=st.beacon_loop, daemon=True).start()
    if not a.demo: threading.Thread(target=st.save_loop, daemon=True).start()
    if a.demo: threading.Thread(target=demo_loop, args=(st,), daemon=True).start()
    else:
        threading.Thread(target=st.rx_loop, daemon=True).start()
        threading.Thread(target=st.level_loop, daemon=True).start()
    srv = QuietServer((a.host, a.port), make_handler(st, a.port))
    srv.daemon_threads = True
    print(f"open http://{'127.0.0.1' if st.bind_any else a.host}:{a.port} in your browser" + ("  (demo mode)" if a.demo else ""))
    if st.bind_any: print("WARNING: no login - anyone who can reach this port can transmit through your radio")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally:
        if not a.demo: st.save_state()

if __name__ == "__main__":
    main()
