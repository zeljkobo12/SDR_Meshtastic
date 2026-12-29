#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 YU7TTY
"""mesh.py - small Meshtastic client for the GNU Radio TX/RX flowgraphs. One file, no other scripts needed.

  python mesh.py text "Hello"         send a text message on the configured channel
  python mesh.py nodeinfo             announce your node name (long/short name from the config)
  python mesh.py position             broadcast your fixed position (set lat/lon/alt in the config first)
  python mesh.py listen               print received packets (decrypted for channels in the config)
  python mesh.py chat                 listen and send in one window: type a line + Enter to send
  python mesh.py config               show the config file (created on first run, edit it freely)
  python mesh.py addchannel "NoviSad" --key AQ==   add a channel to the config

Options for text/nodeinfo/chat:  --channel NAME   --repeat N   --dry-run (text/nodeinfo only)
Chat commands:  /nodeinfo   /position   /channel NAME   /who   /quit

The config file mesh_config.json is created next to this script. Keys are base64 as in the Meshtastic app.
Requires: pyzmq, cryptography.   (GNU Radio's pmt is optional.)
"""
import argparse, hashlib, json, os, struct, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "mesh_config.json")
DEFAULT_KEY = bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901")
DEFAULTS = {
    "tx_host": "127.0.0.1", "tx_port": 30004,      # TX flowgraph: ZMQ PULL
    "level_port": 20102,                           # RX flowgraph level stream (for the SNR display)
    "rx_host": "127.0.0.1", "rx_port": 20002,      # RX flowgraph: ZMQ PUB (MediumFast)
    "sender": "0x0DEAD001",                        # replaced by a random number when the file is created
    "long_name": "SDR Meshtastic", "short_name": "SDR",
    "tx_channel": "Srbija",
    "channels": [{"name": "Srbija", "key": "AQ=="}, {"name": "NoviSad", "key": "AQ=="}, {"name": "SrbijaMesh", "key": "AQ=="}, {"name": "MediumFast", "key": "AQ=="}],
    "hops": 3, "repeat": 1,
    "beacon_hours": 2,                             # web UI: automatic node info (+ position) every N hours, 0 = off
    "beacon_channels": None,                       # list of channel names; None = only tx_channel
    "beacon_position": True,                       # also send the fixed position (needs lat/lon below)
    "lat": None, "lon": None, "alt": 0,            # fixed position (decimal degrees, metres) for the 'position' command
}
PORTS = {1: "TEXT", 3: "POSITION", 4: "NODEINFO", 5: "ROUTING", 6: "ADMIN", 8: "WAYPOINT", 32: "REPLY",
         66: "RANGETEST", 67: "TELEMETRY", 70: "TRACEROUTE", 71: "NEIGHBORINFO", 73: "MAPREPORT"}

# ---------------------------------------------------------------- config
def load_config():
    if not os.path.exists(CONFIG):
        import random
        new = dict(DEFAULTS)
        new["sender"] = "0x%08X" % random.randint(0x10000000, 0xFFFFFFF0)     # every installation needs its own node number
        with open(CONFIG, "w") as f:
            json.dump(new, f, indent=2)
        print(f"(created {CONFIG} with defaults; your node number is {new['sender']} - set your own name and position in it)")
    cfg = dict(DEFAULTS)
    with open(CONFIG) as f:
        cfg.update(json.load(f))
    cfg["sender_int"] = int(str(cfg["sender"]), 0)
    return cfg

def parse_key(text):
    import base64, re
    t = str(text).strip()
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) in (32, 64):
        return bytes.fromhex(t)
    t = t.replace("-", "+").replace("_", "/")
    key = base64.b64decode(t + "=" * (-len(t) % 4))
    if len(key) == 1:                      # PSK index: 1 = default key, n = default key with last byte + n-1
        if key[0] == 0:
            raise SystemExit("PSK index 0 (no encryption) is not supported")
        k = bytearray(DEFAULT_KEY); k[15] = (k[15] + key[0] - 1) & 0xFF
        return bytes(k)
    if len(key) not in (16, 32):
        raise SystemExit(f"key must be 16 or 32 bytes, got {len(key)}")
    return key

def xor_all(b):
    r = 0
    for x in b: r ^= x
    return r

def chan_hash(name, key):
    return xor_all(name.encode()) ^ xor_all(key)

def channel_table(cfg):
    return {chan_hash(c["name"], parse_key(c["key"])): (c["name"], parse_key(c["key"])) for c in cfg["channels"]}

def find_channel(cfg, name):
    for c in cfg["channels"]:
        if c["name"].lower() == name.lower():
            return c["name"], parse_key(c["key"])
    raise SystemExit(f"channel '{name}' is not in {CONFIG}; known: " + ", ".join(c["name"] for c in cfg["channels"]))

# ---------------------------------------------------------------- protobuf (minimal)
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)

def f_bytes(num, data): return varint((num << 3) | 2) + varint(len(data)) + data
def f_varint(num, v): return varint(num << 3) + varint(v)

def rd_varint(b, i):
    n = s = 0
    while True:
        c = b[i]; i += 1
        n |= (c & 0x7F) << s; s += 7
        if not c & 0x80: return n, i

def parse_pb(b):
    out, i = {}, 0
    while i < len(b):
        tag, i = rd_varint(b, i)
        f, w = tag >> 3, tag & 7
        if w == 0: out[f], i = rd_varint(b, i)
        elif w == 2:
            n, i = rd_varint(b, i); out[f] = b[i:i+n]; i += n
        elif w == 5: out[f] = struct.unpack("<I", b[i:i+4])[0]; i += 4
        elif w == 1: out[f] = struct.unpack("<Q", b[i:i+8])[0]; i += 8
        else: raise ValueError("bad wire type")
    return out

# ---------------------------------------------------------------- crypto / packet
def aes_ctr(key, pid, frm, data):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    nonce = struct.pack("<QI", pid, frm) + b"\0" * 4
    return Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(data)

def build_packet(data, sender, dest, channel, key, hops):
    pid = int.from_bytes(os.urandom(4), "little")
    flags = (hops & 7) | ((hops & 7) << 5)
    header = struct.pack("<IIIBBBB", dest, sender, pid, flags, chan_hash(channel, key), 0, 0)
    return header + aes_ctr(key, pid, sender, data)

# --- direct messages: Meshtastic "PKC" (X25519 key exchange + AES-CCM, channel byte 0)
def get_private(cfg):
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    get_pubkey(cfg)                                    # makes sure the key pair exists
    return x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(json.load(open(CONFIG))["private_key"]))

def _pkc_key(priv, their_pub):
    from cryptography.hazmat.primitives.asymmetric import x25519
    return hashlib.sha256(priv.exchange(x25519.X25519PublicKey.from_public_bytes(their_pub))).digest()

def _pkc_nonce(pid, frm, extra):
    n = bytearray(16)
    n[0:8] = struct.pack("<Q", pid); n[8:12] = struct.pack("<I", frm)
    if extra: n[4:8] = struct.pack("<I", extra)        # the extra nonce overwrites the upper half of the packet id
    return bytes(n[:13])

def pkc_encrypt(priv, their_pub, pid, frm, data):
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    extra = int.from_bytes(os.urandom(4), "little") or 1
    ct = AESCCM(_pkc_key(priv, their_pub), tag_length=8).encrypt(_pkc_nonce(pid, frm, extra), data, None)   # ciphertext + 8-byte tag
    return ct + struct.pack("<I", extra)

def pkc_decrypt(priv, their_pub, pid, frm, payload):
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    extra = struct.unpack("<I", payload[-4:])[0]
    return AESCCM(_pkc_key(priv, their_pub), tag_length=8).decrypt(_pkc_nonce(pid, frm, extra), payload[:-4], None)

def build_packet_dm(cfg, data, sender, dest, their_pub, hops):
    pid = int.from_bytes(os.urandom(4), "little")
    flags = (hops & 7) | ((hops & 7) << 5)
    header = struct.pack("<IIIBBBB", dest, sender, pid, flags, 0, 0, 0)       # channel byte 0 = public-key encrypted
    return header + pkc_encrypt(get_private(cfg), their_pub, pid, sender, data)

def _signed32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= 1 << 31 else v

def parse_route(b):
    """RouteDiscovery: route / route_back = node ids, snr_towards / snr_back = SNR in quarter dB (packed or not)."""
    out, i = {1: [], 2: [], 3: [], 4: []}, 0
    while i < len(b):
        tag, i = rd_varint(b, i)
        f, w = tag >> 3, tag & 7
        if w == 2:
            n, i = rd_varint(b, i); chunk = b[i:i+n]; i += n
            if f in (1, 3): out.setdefault(f, []).extend(struct.unpack("<I", chunk[k:k+4])[0] for k in range(0, len(chunk) - 3, 4))
            elif f in (2, 4):
                j = 0
                while j < len(chunk):
                    v, j = rd_varint(chunk, j); out[f].append(_signed32(v))
        elif w == 5:
            v = struct.unpack("<I", b[i:i+4])[0]; i += 4
            if f in (1, 3): out[f].append(v)
        elif w == 0:
            v, i = rd_varint(b, i)
            if f in (2, 4): out[f].append(_signed32(v))
        else: break
    return {"route": out[1], "snr_towards": out[2], "route_back": out[3], "snr_back": out[4]}

def tr_info(d):
    if d.get(1) == 70:
        try: return {"request_id": d.get(6), "route": parse_route(d.get(2, b""))}
        except Exception: pass
    return {"request_id": d.get(6), "route": None}

def data_traceroute():
    return f_varint(1, 70) + f_bytes(2, b"") + f_varint(3, 1)          # TRACEROUTE_APP, empty RouteDiscovery, want_response

def data_traceroute_reply(request_id, route, snr_towards):
    """Answer to a traceroute request: the route the request took (node ids, 0xFFFFFFFF = relay that could not name itself)
    and the SNR of each link in quarter dB (-128 = unknown). request_id = packet id of the request."""
    rd = b""
    if route: rd += f_bytes(1, b"".join(struct.pack("<I", n) for n in route))
    if snr_towards: rd += f_bytes(2, b"".join(varint(v & 0xFFFFFFFFFFFFFFFF) for v in snr_towards))
    return f_varint(1, 70) + f_bytes(2, rd) + varint((6 << 3) | 5) + struct.pack("<I", request_id)

def text_ok(pl):
    """Text of a text-message payload, or None when it is not text at all (a damaged packet)."""
    t = text_body(pl)
    return None if t.startswith("[not text:") else t

def text_body(pl):
    """Text of a text-message payload. Normal text is UTF-8 (Cyrillic included). Anything else is shown as hex instead of
    garbage characters, after trying the usual compression formats."""
    try: return pl.decode("utf-8")
    except UnicodeDecodeError: pass
    import zlib
    for wb, name in ((15, "zlib"), (-15, "deflate")):
        try: return zlib.decompress(pl, wb).decode("utf-8") + f"  [{name}-decompressed]"
        except Exception: pass
    return f"[not text: {len(pl)} bytes] {pl.hex()}"

def data_text(text, reply_id=None, emoji=False):
    d = f_varint(1, 1) + f_bytes(2, text.encode())
    if reply_id: d += varint((7 << 3) | 5) + struct.pack("<I", reply_id)       # Data.reply_id: packet id of the message answered
    if emoji: d += varint((8 << 3) | 5) + struct.pack("<I", 1)                # Data.emoji = 1: this text is a reaction ("tapback")
    return d

def data_nodeinfo(sender, long_name, short_name, pubkey=None):
    user = (f_bytes(1, f"!{sender:08x}".encode()) + f_bytes(2, long_name.encode())
            + f_bytes(3, short_name[:4].encode()) + f_varint(5, 255))
    if pubkey: user += f_bytes(8, pubkey)              # User.public_key, lets other nodes see a key for this node
    return f_varint(1, 4) + f_bytes(2, user)

def f_fixed32(num, v): return varint((num << 3) | 5) + struct.pack("<i", v)

def data_position(lat, lon, alt=0):
    pos = (f_fixed32(1, round(lat * 1e7)) + f_fixed32(2, round(lon * 1e7)) + f_varint(3, int(alt) & 0xFFFFFFFFFFFFFFFF)
           + varint((4 << 3) | 5) + struct.pack("<I", int(time.time())) + f_varint(5, 1))   # 1 = manual/fixed location
    return f_varint(1, 3) + f_bytes(2, pos)

def data_telemetry(battery, voltage, temp=None):
    dm = f_varint(1, battery) + f_fixed32_f(2, voltage)
    env = f_fixed32_f(1, temp) if temp is not None else b""
    t = f_bytes(2, dm) + (f_bytes(3, env) if env else b"")
    return f_varint(1, 67) + f_bytes(2, t)

def f_fixed32_f(num, v): return varint((num << 3) | 5) + struct.pack("<f", v)

def _sint(v): return v - (1 << 32) if v >= (1 << 31) else v
def _flt(v): return struct.unpack("<f", struct.pack("<I", v))[0]

def extras(port, pl):
    """Position / telemetry fields of a packet as a dict (empty if there are none or they cannot be parsed)."""
    try:
        if port == 3:
            p = parse_pb(pl)
            if 1 in p and 2 in p and (p[1] or p[2]):
                out = {"lat": round(_sint(p[1]) / 1e7, 5), "lon": round(_sint(p[2]) / 1e7, 5)}
                if 3 in p: out["alt"] = _sint(p[3] & 0xFFFFFFFF)
                return out
        elif port == 67:
            t = parse_pb(pl); out = {}
            if 2 in t:
                dm = parse_pb(t[2])
                if 1 in dm and dm[1] <= 101: out["batt"] = dm[1]
                if 2 in dm: out["volt"] = round(_flt(dm[2]), 2)
            if 3 in t:
                env = parse_pb(t[3])
                if 1 in env: out["temp"] = round(_flt(env[1]), 1)
                if 2 in env: out["hum"] = round(_flt(env[2]))
            return out
    except Exception:
        pass
    return {}

def airtime(nbytes, sf=9, bw=250000, cr=1, preamble=16):
    """Time on air in seconds for one LoRa packet (explicit header, CRC on); MediumFast by default."""
    import math
    tsym = (2 ** sf) / bw
    n = 8 + max(math.ceil((8 * nbytes - 4 * sf + 28 + 16) / (4 * sf)) * (cr + 4), 0)
    return (preamble + 4.25 + n) * tsym

def get_pubkey(cfg):
    """X25519 public key for this node; the keypair is created once and kept in the config file."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization as ser
    raw_cfg = json.load(open(CONFIG))
    if not raw_cfg.get("private_key"):
        priv = x25519.X25519PrivateKey.generate()
        raw_cfg["private_key"] = base64.b64encode(priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())).decode()
        json.dump(raw_cfg, open(CONFIG, "w"), indent=2)
        print("(generated a node key pair, stored in the config - keep that file private)")
    priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(raw_cfg["private_key"]))
    return priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

def position_data(cfg):
    if cfg.get("lat") is None or cfg.get("lon") is None:
        raise SystemExit(f"set \"lat\" and \"lon\" (decimal degrees, e.g. 45.2671) in {CONFIG} first")
    return data_position(float(cfg["lat"]), float(cfg["lon"]), cfg.get("alt") or 0)

_tx_sock = None
def transmit(cfg, pkt, repeat, dry):
    hexstr = pkt.hex()
    if dry:
        print(hexstr); return
    global _tx_sock
    import zmq
    if _tx_sock is None:
        _tx_sock = zmq.Context().socket(zmq.PUSH)
        _tx_sock.connect(f"tcp://{cfg['tx_host']}:{cfg['tx_port']}")
    try:
        from gnuradio import pmt
        msg = pmt.serialize_str(pmt.intern(hexstr))
    except ImportError:
        raw = hexstr.encode()
        msg = b"\x02" + struct.pack(">H", len(raw)) + raw      # hand-made PMT symbol
    for _ in range(repeat):
        _tx_sock.send(msg)

def send_text(cfg, text, channel, repeat, dry=False):
    name, key = find_channel(cfg, channel)
    transmit(cfg, build_packet(data_text(text), cfg["sender_int"], 0xFFFFFFFF, name, key, cfg["hops"]), repeat, dry)
    print(f"sent on {name} (hash {chan_hash(name, key):#04x}): {text}")

def send_nodeinfo(cfg, channel, repeat, dry=False):
    name, key = find_channel(cfg, channel)
    data = data_nodeinfo(cfg["sender_int"], cfg["long_name"], cfg["short_name"], get_pubkey(cfg))
    transmit(cfg, build_packet(data, cfg["sender_int"], 0xFFFFFFFF, name, key, cfg["hops"]), repeat, dry)
    print(f"nodeinfo sent on {name}: {cfg['long_name']} ({cfg['short_name']})")

def send_position(cfg, channel, repeat, dry=False):
    name, key = find_channel(cfg, channel)
    transmit(cfg, build_packet(position_data(cfg), cfg["sender_int"], 0xFFFFFFFF, name, key, cfg["hops"]), repeat, dry)
    print(f"position sent on {name}: {cfg['lat']}, {cfg['lon']}, {cfg.get('alt') or 0} m")

# ---------------------------------------------------------------- receive
class Receiver:
    def __init__(self, cfg, show_all=False):
        self.cfg, self.show_all = cfg, show_all
        self.table = channel_table(cfg)
        self.pubkeys = {}                                    # node id -> 32-byte public key (from NodeInfo)
        self.names = {cfg["sender_int"]: cfg["long_name"]}   # node id -> long name (own name preloaded)
        self.seen = {}             # (from, id) -> time, for de-duplication of repeats/relays
        self.hidden = 0

    def who(self, n): return self.names.get(n) or f"!{n:08x}"

    def decode(self, m):
        """Parse one packet. Returns None (ignore/duplicate) or a dict with type 'packet', 'other' or 'bad'."""
        if len(m) < 17: return None
        to, frm, pid, fl, ch, nh, rl = struct.unpack("<IIIBBBB", m[:16])
        now = time.time()
        self.seen = {k: v for k, v in self.seen.items() if now - v < 120}
        if (frm, pid) in self.seen: return None
        self.seen[(frm, pid)] = now
        base = {"ts": now, "frm": frm, "to": to, "pid": pid, "hop_limit": fl & 7, "hop_start": fl >> 5, "hash": ch, "relay": rl}
        me = self.cfg["sender_int"]
        if ch == 0 and frm == me:
            return dict(base, type="own")                    # a relay repeating our own direct message
        if ch == 0 and to == me:                             # direct message for us (public-key encrypted)
            pub = self.pubkeys.get(frm)
            if not pub: return dict(base, type="bad", nokey=True)
            try:
                d = parse_pb(pkc_decrypt(get_private(self.cfg), pub, pid, frm, m[16:]))
                port, pl = d.get(1, 0), d.get(2, b"")
                if port == 1 and text_ok(pl) is None:
                    return dict(base, type="bad", damaged=True, channel="direct", raw=pl.hex())
                return dict(base, type="packet", channel="direct", kind=PORTS.get(port, f"port {port}"), port=port,
                            body=text_body(pl) if port == 1 else f"{len(pl)} bytes", short="",
                            reply_id=d.get(7), emoji=bool(d.get(8)), want=bool(d.get(3)), **tr_info(d), extra=extras(port, pl),
                            quiet=(port != 1 and not self.show_all))
            except Exception:
                return dict(base, type="bad")
        if ch not in self.table:
            self.hidden += 1
            return dict(base, type="other")
        cname, key = self.table[ch]
        try:
            d = parse_pb(aes_ctr(key, pid, frm, m[16:]))
            port, pl = d.get(1, 0), d.get(2, b"")
            kind = PORTS.get(port, f"port {port}")
            short = ""
            if port == 1:
                body = text_ok(pl)
                if body is None:                                     # not text: most likely a damaged packet (CRC not checked)
                    return dict(base, type="bad", damaged=True, channel=cname, raw=pl.hex())
            elif port == 4:
                u = parse_pb(pl)
                ln = u.get(2, b"").decode("utf-8", "replace"); short = u.get(3, b"").decode("utf-8", "replace")
                if ln: self.names[frm] = ln
                if len(u.get(8, b"")) == 32: self.pubkeys[frm] = u[8]
                body = f"{ln} ({short})"
            else:
                body = f"{len(pl)} bytes"
        except Exception:
            self.hidden += 1
            return dict(base, type="bad")
        return dict(base, type="packet", channel=cname, kind=kind, port=port, body=body, short=short,
                    reply_id=d.get(7), emoji=bool(d.get(8)), want=bool(d.get(3)), **tr_info(d), extra=extras(port, pl),
                    quiet=(port not in (1, 4) and not self.show_all))

    def handle(self, m):
        r = self.decode(m)
        if not r or r["type"] != "packet" or r["quiet"]: return
        dest = "" if r["to"] == 0xFFFFFFFF else f" -> {self.who(r['to'])}"
        print(f"{time.strftime('%H:%M:%S')} [{r['channel']}] {self.who(r['frm'])}{dest} "
              f"(hops {r['hop_limit']}/{r['hop_start']}) {r['kind']}: {r['body']}")

    def loop(self):
        import zmq
        s = zmq.Context().socket(zmq.SUB)
        s.connect(f"tcp://{self.cfg['rx_host']}:{self.cfg['rx_port']}")
        s.setsockopt(zmq.SUBSCRIBE, b"")
        while True:
            self.handle(s.recv())

def cmd_listen(cfg, a):
    r = Receiver(cfg, a.all)
    print(f"listening on {cfg['rx_host']}:{cfg['rx_port']}; channels: " +
          ", ".join(f"{n} ({h:#04x})" for h, (n, _) in r.table.items()))
    try: r.loop()
    except KeyboardInterrupt: pass

def cmd_chat(cfg, a):
    r = Receiver(cfg, a.all)
    threading.Thread(target=r.loop, daemon=True).start()
    ch = a.channel or cfg["tx_channel"]
    print(f"chat on '{ch}' as {cfg['long_name']} - type a message and press Enter. /nodeinfo /channel NAME /who /quit")
    while True:
        try: line = input()
        except (EOFError, KeyboardInterrupt): break
        line = line.strip()
        if not line: continue
        if line.startswith(("python ", "python3 ", "py ", "mesh.py")) or ".py " in line[:40]:
            print("(not sent: that looks like a shell command. Chat sends everything you type as a message - use /quit first, "
                  "or type /nodeinfo, /channel NAME, /who)")
            continue
        if line == "/quit": break
        elif line == "/nodeinfo": send_nodeinfo(cfg, ch, a.repeat or cfg["repeat"])
        elif line == "/position":
            try: send_position(cfg, ch, a.repeat or cfg["repeat"])
            except SystemExit as e: print(e)
        elif line == "/who": print(", ".join(f"{v} (!{k:08x})" for k, v in r.names.items()) or "(no names heard yet)")
        elif line.startswith("/channel"):
            new = line[8:].strip()
            try: find_channel(cfg, new); ch = new; print(f"now sending on {ch}")
            except SystemExit as e: print(e)
        else: send_text(cfg, line, ch, a.repeat or cfg["repeat"])

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Small Meshtastic client for the GNU Radio flowgraphs")
    ap.add_argument("cmd", choices=["text", "nodeinfo", "position", "listen", "chat", "config", "addchannel"])
    ap.add_argument("message", nargs="?", help="text to send (for 'text') or channel name (for 'addchannel')")
    ap.add_argument("--key", default="AQ==", help="channel key, base64 as in the app (for 'addchannel', default AQ==)")
    ap.add_argument("--channel", help="channel name from the config (default: tx_channel)")
    ap.add_argument("--repeat", type=int, default=0, help="send N copies (default from config)")
    ap.add_argument("--dry-run", action="store_true", help="print the packet hex, do not send")
    ap.add_argument("--all", action="store_true", help="also show position/telemetry/etc. when listening")
    a = ap.parse_args()
    cfg = load_config()
    ch = a.channel or cfg["tx_channel"]
    rep = a.repeat or cfg["repeat"]
    if a.cmd == "config": print(json.dumps({k: v for k, v in cfg.items() if k != "sender_int"}, indent=2)); print(f"(file: {CONFIG})")
    elif a.cmd == "addchannel":
        if not a.message: ap.error("addchannel needs a channel name")
        parse_key(a.key)                                   # validate
        chans = [c for c in cfg["channels"] if c["name"].lower() != a.message.lower()]
        chans.append({"name": a.message, "key": a.key})
        with open(CONFIG) as f: raw = json.load(f)
        raw["channels"] = chans
        with open(CONFIG, "w") as f: json.dump(raw, f, indent=2)
        print(f"channel '{a.message}' saved (hash {chan_hash(a.message, parse_key(a.key)):#04x}); channels now: " + ", ".join(c["name"] for c in chans))
    elif a.cmd == "text":
        if not a.message: ap.error("text needs a message")
        send_text(cfg, a.message, ch, rep, a.dry_run)
    elif a.cmd == "nodeinfo": send_nodeinfo(cfg, ch, rep, a.dry_run)
    elif a.cmd == "position": send_position(cfg, ch, rep, a.dry_run)
    elif a.cmd == "listen": cmd_listen(cfg, a)
    elif a.cmd == "chat": cmd_chat(cfg, a)

if __name__ == "__main__":
    main()
