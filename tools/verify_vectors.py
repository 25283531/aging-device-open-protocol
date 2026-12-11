#!/usr/bin/env python3
r"""AJP1 wire-spec v0.4.22 test vectors -- independent reproduction.

Usage:  pip install cbor2 cryptography
        python3 tools/verify_vectors.py   # exit 0 = V1-V13 reproduce byte-for-byte

This is the mechanical freeze check proposed in the DeepSeek v0.4.1 review:
reviewers run this script instead of eyeballing hex. It recomputes every
vector from the fixed inputs and asserts the spec's published values.
Every published value has a LITERAL assertion below: flipping any published
byte in the spec must fail this run (DeepSeek v0.4.3 P0-1).

Changes vs v0.4.3 (v4 script):
- M2 transcript segment now INCLUDES the subtype byte 0x02 (V4: 100->101B,
  V6: 133->134B); V4/V6 fully recomputed (TH, K_HS, FK, Finished, DeviceKey,
  M2 signature, M3/M4). The 100B reading was ambiguous text, not a vector bug.
- ACK gains 2B peer_epoch (V2 recomputed; fixed part 10->12B, pending_cmd
  205->203B direct / 171->169B relayed).
- Literal assertions for EVERY published value (V1-V13) + negative tests.
- v0.4.5 (DeepSeek P1-5): expected values are ALSO extracted from the wire spec
  .md itself (regex over sections 15.2/15.4-15.7/15.9-15.11); computed == extracted
  is asserted, so editing a published hex in the doc breaks this run.
- v0.4.6 (ChatGPT P1-3 + DeepSeek P1-10): DOC extraction extended to V1, V3, V11,
  V12 (regex over sections 15.1/15.3/15.12/15.13); V8/V9/V10 recomputed
  (V8 ack_seq 0->100 + flags 0x00/0x16->0x08/0x10; V9 64B->63B + flags 0x10;
  V10 inner hub_seq 42->43, closing the GCM nonce-reuse leak); new V11
  (cold-start Rekey recovery, boot 3->4) and V12 (CRL serialization + Ed25519).
- v0.4.7 (ChatGPT P1-2): DOC extraction extended to ALL published sub-fields
  (114 values: V2 payload; V4/V6 every intermediate incl. S/PREFIX/transcript/
  M1/M1b/M2/M2b/K_HS/FK/Finished/DeviceKey/M3/M4/ct/tag; V5 relay key+header;
  V6 SPAKE2+ points/TT/K_main/confirm + wrong-password K_shared from section
  15.8; V7 keys/HMACs/CBORs/ct/tag; V8/V9/V10/V11 payloads/headers/ct/tag;
  V10 relay down key; V11 boot-4 key + heartbeat CBOR; V12 entries).
  V9 recomputed (ack_seq 0->100, ct differs 1B, tag recomputed).
- v0.4.8 (ChatGPT P1-3): docstring said 113 values; the DOC dict actually
  extracts 114 (V6 has 24 intermediates, not 23). Number corrected; no
  vector changed, no extraction logic changed.
- v0.4.9 (DeepSeek P1-4): DOC extraction extended to the 16 published values
  the v0.4.8 claim missed (133 values total: V1/V2 split ct/tag, Nonce, HKDF
  Info/PRK; V3 CA + hub Ed25519 pubkeys; V8 duplicate plaintext line; common
  inputs DeviceKey/home_id from the section 15 preamble; plus the 3 standalone
  header lines the full flip test caught -- V1/V2/V8-resend headers, same
  two-representations drift class as the split ct/tag). Full flip test over all
  section 15 label:HEX lines with >=16 hex exits 1 on every line (127 lines);
  the 4 shorter label lines (8-12 hex) were still missed -- see v0.4.10.
- v0.4.10 (DeepSeek P1-2): DOC extraction extended to the 4 remaining published
  values (137 values total: common inputs hub_node/dev_node from the section 15
  preamble; V12 crl_version/issuer_key_id decomposition lines). The flip test
  is extended to every section-15 line with >=8 hex (148 lines): all 133
  label:HEX lines exit 1; the 13 remaining exit-0 lines are 2 map-decomposition
  lines and 11 prose lines whose values are already pinned on label lines.
  The "0 漏网" claim is now scoped to the label:HEX set.
  NOTE: the V3 beacon payload (06 00 07) and the full 205B beacon frame are NOT
  published as hex in the .md (only cert/header/signature are), so they stay
  pinned by the literal assert + their extracted components.
- v0.4.11 (DeepSeek P1-1 + ChatGPT FLAG-3): DOC extraction extended to the 4
  published values of new V13 (141 values total: pre-wrap frame boot=0xFF05
  WRAP=0 + post-wrap frame boot=0x0100 WRAP=1, each with its session key and
  full frame; the WRAP bit sits inside the 18B header (AAD), so flipping it
  changes the tag -- asserted). The v0.4.10 flip-test scope claim was wrong
  (133+13=146, 2 non-label lines missing, 1 exit-1 non-label line counted as
  exit-0); corrected to per-string scope: 153 lines with >=8 hex = 137
  label:HEX lines (regex ^\s*[^:`\n]{1,60}:\s*[0-9A-F]{8,}) all exit 1
  + 16 non-label lines (13 all-strings exit 0: 2 map decompositions + 11 prose
  lines; 3 with an exit-1 string: 15.8 wrong-password line, 15.11 relay
  common-input line, 15.13 CRL common-input line); 167 strings flipped, 26
  uncaught, all in the 13 exit-0 lines' duplicate copies or map
  decompositions. The flip test is now a committed tool (tools/flip_test.py)
  instead of a docstring claim; a loose "colon then hex" rule overcounts 4
  non-label lines (15.4 M2 pubkey note, 15.13 CRL common-input line, 15.13
  map(3)/map(1) decompositions) because the hex does not directly follow the
  colon.
- v0.4.12 (DeepSeek P1-4): V13 pre-wrap frame is now the Rekey reply (0x45,
  66B) instead of a fall Data -- the new epoch's first authenticated frame
  must be the reply (seq=0), not a Data with seq=0. DOC extraction extended
  to the reply HMAC + reply CBOR (143 values total). Flip classification
  re-measured for v0.4.12: 155 lines with >=8 hex = 139 label:HEX lines
  all exit 1 + 16 non-label lines (13 all-strings exit 0 + 3 with an exit-1
  string); 170 strings flipped, 27 uncaught, all duplicate copies or map
  decompositions (the V13 common-input line's rekey_nonce is a repeat of the
  V7 published value). Docstring made raw
  (r-prefix): the label:HEX regex in it uses single backslashes, which a plain
  docstring warns on (SyntaxWarning) and mis-renders (backslash-n becomes a real newline).
- v0.4.13: no vector changed; flip_test.py gains a baseline exit-0 check
  (run the unmodified verify script once before flipping, abort if it is
  not exit 0). DOC still 143; flip classification still 155/139/170/27.
- v0.4.14: no vector changed; W§4.1 L154 splits the old-epoch WRAP-path
  sentence into the hub-confirmed-new-epoch / hub-still-in-old-epoch
  (reply lost) cases. DOC still 143; flip classification still
  155/139/170/27.
- v0.4.15: no vector changed; W§4.1 guard tightened (wrap epoch start
  >= 0xFF00, post-wrap observed_boot < 0xFF00) and a per-epoch persisted
  wrapped flag rejects a second wrap rebuild. DOC still 143; flip
  classification still 155/139/170/27.
- v0.4.16: no vector changed; W§4.1 adds a sender-side wraparound
  self-check (no encryption when the epoch start is < 0xFF00 and it has
  wrapped, or when it has wrapped twice), clears `wrapped` in the
  first-frame transaction, and rewrites threat-table level 3. DOC still
  143; flip classification still 155/139/170/27.
- v0.4.17: no vector changed; W§4.1 fixes the (b) criterion (prohibit when
  wraps >= 1 AND boot >= the epoch start boot; wraps >= 2 always
  prohibited), rewrites the (a) GCM reason as confidentiality
  (C1^C2 = P1^P2), extends the self-check to the hub's downlink hub_boot,
  and prohibits encryption when the epoch start count is unavailable.
- v0.4.18: no vector changed; W§4.1 extends the self-check to the relay
  (relay_boot, uplink outer Relay frames only), scopes the hub-side (b)
  stop-sending to the affected device, and tightens the Rekey timing
  wording to "before boot reaches the epoch start boot again".
- v0.4.19: no vector changed; W§4.1 disambiguates 16-bit vs 32-bit in the
  self-check mapping (frame-header 16-bit boot values; wraps from 32-bit
  counters); W§11.2 adds the relay outer receiver-side wraparound rule
  (last_relay_boot baseline, wrapped flag) and the outer bit5 now carries
  the outer sender's own wrap state.
- v0.4.20: no vector changed; W§11.2 completes the relay outer wraparound
  rule with the §4.1 state details (guard anchor, last_relay_boot mandatory
  persistence, wrapped cleared on epoch change, failure branch) and the
  second-wrap rejection is count-and-report only (no 0x08 directed recovery).
- v0.4.21: no vector changed; W§11.2 closes the failure-branch gap for
  post-wrap high boot frames (wrapped=1 and observed >= 0xFF00 are always
  rejected, baseline not updated, no new window) and clarifies the
  second-wrap rejection as gateway-internal counting + family-side alarm
  (no gateway event 32).
- v0.4.22: no vector changed; W§11.2 pins down the second-wrap reporting
  channel: gateway-local sound+light + app push, no MQTT event and no
  gateway event 32 (event 30 is device_revoked and 31 is
  pair_attempt_blocked, neither fits).
  DOC still 143; flip classification still 155/139/170/27.
Vectors 1, 3, 5, 7 are unchanged from v0.4.3 and are re-verified here.
"""
import hashlib, hmac as hmac_mod, sys
import cbor2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# ---------- P-256 (for SPAKE2+), copied from verified /tmp/spake2p_verify.py ----------
P256 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A256 = P256 - 3
B256 = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G256 = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
INF = None


def _add(Pt, Qt):
    if Pt is INF: return Qt
    if Qt is INF: return Pt
    x1, y1 = Pt; x2, y2 = Qt
    if x1 == x2 and (y1 + y2) % P256 == 0: return INF
    if Pt == Qt:
        lam = (3*x1*x1 + A256) * pow(2*y1, -1, P256) % P256
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256) % P256
    x3 = (lam*lam - x1 - x2) % P256
    return (x3, (lam*(x1 - x3) - y1) % P256)


def _mul(k, Pt):
    R, Q = INF, Pt
    while k:
        if k & 1: R = _add(R, Q)
        Q = _add(Q, Q); k >>= 1
    return R


def _uncomp(Pt):
    x, y = Pt
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _decomp(d):
    assert d[0] in (0x02, 0x03) and len(d) == 33
    x = int.from_bytes(d[1:], "big")
    y = pow((pow(x, 3, P256) + A256*x + B256) % P256, (P256 + 1)//4, P256)
    if (y & 1) != (d[0] & 1): y = P256 - y
    return (x, y)


def _len8le(b): return len(b).to_bytes(8, "little")


def _hkdf(ikm, salt, info, length):
    if salt is None: salt = bytes(32)
    prk = hmac_mod.new(salt, ikm, hashlib.sha256).digest()
    out, t, c = b"", b"", 1
    while len(out) < length:
        t = hmac_mod.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        out += t; c += 1
    return out[:length]


M256 = _decomp(bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
N256P = _decomp(bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))


def spake2p(w0, w1, x, y, idP, idV, context):
    L = _mul(w1, G256)
    X = _add(_mul(x, G256), _mul(w0, M256))
    Y = _add(_mul(y, G256), _mul(w0, N256P))
    Ym = _add(Y, _mul((-w0) % N256, N256P))
    Z = _mul(x, Ym); V = _mul(w1, Ym)
    Xm = _add(X, _mul((-w0) % N256, M256))
    assert _mul(y, Xm) == Z and _mul(y, L) == V
    TT = (_len8le(context) + context + _len8le(idP) + idP + _len8le(idV) + idV
          + _len8le(_uncomp(M256)) + _uncomp(M256) + _len8le(_uncomp(N256P)) + _uncomp(N256P)
          + _len8le(_uncomp(X)) + _uncomp(X) + _len8le(_uncomp(Y)) + _uncomp(Y)
          + _len8le(_uncomp(Z)) + _uncomp(Z) + _len8le(_uncomp(V)) + _uncomp(V)
          + _len8le(w0.to_bytes(32, "big")) + w0.to_bytes(32, "big"))
    k_main = hashlib.sha256(TT).digest()
    conf = _hkdf(k_main, None, b"ConfirmationKeys", 64)
    k_shared = _hkdf(k_main, None, b"SharedKey", 32)
    return dict(L=L, X=X, Y=Y, Z=Z, V=V, TT=TT, k_main=k_main,
                k_confP=conf[:32], k_confV=conf[32:], k_shared=k_shared,
                confirmP=hmac_mod.new(conf[:32], _uncomp(Y), hashlib.sha256).digest(),
                confirmV=hmac_mod.new(conf[32:], _uncomp(X), hashlib.sha256).digest())


# ---------- AJP1 helpers ----------
def hx(b): return b.hex().upper()


def hkdf(ikm, salt, info, length):
    return _hkdf(ikm, salt, info, length)


def aead_enc(key, nonce, aad, pt):
    c = Cipher(algorithms.AES(key), modes.GCM(nonce))
    e = c.encryptor(); e.authenticate_additional_data(aad)
    ct = e.update(pt) + e.finalize()
    return ct, e.tag


def aead_dec(key, nonce, aad, ct, tag):
    c = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
    d = c.decryptor(); d.authenticate_additional_data(aad)
    return d.update(ct) + d.finalize()  # raises InvalidTag on failure


def hdr(ver_type, flags, peer_id, boot, seq, ln):
    return bytes([0x4A, ver_type, flags, 0x01]) + peer_id + boot.to_bytes(2, "big") + seq.to_bytes(4, "big") + ln.to_bytes(2, "big")


def cert(magic_dev_pubkey, dev_type, model, serial, expiry, ca_priv, not_before=0):
    body = b"CC" + bytes([1]) + magic_dev_pubkey + bytes([dev_type]) + model.to_bytes(4, "big") + serial.to_bytes(8, "big") + expiry.to_bytes(4, "big") + not_before.to_bytes(4, "big")
    assert len(body) == 56, len(body)
    return body + ca_priv.sign(body)  # 120B total


def lp(b):  # 2-byte big-endian length prefix
    return len(b).to_bytes(2, "big") + b


# ---------- Common inputs ----------
DEV_KEY = bytes(range(0x00, 0x20))
HOME = bytes.fromhex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF")
HUB_NODE = bytes.fromhex("246F28ABCDF0")
DEV_NODE = bytes.fromhex("246F28ABCDEF")
DEV_MAC = DEV_NODE  # first-pairing default: node_id = link MAC
SALT = b"AJP1-KDF-SALT-V1"


def session_key(direction, boot, epoch=0):
    info = b"AJP1" + bytes([0x01]) + HOME + HUB_NODE + DEV_NODE + bytes([direction]) + boot.to_bytes(2, "big") + epoch.to_bytes(2, "big")
    assert len(info) == 38
    return hkdf(DEV_KEY, SALT, info, 16), info


# ---------- v0.4.5 (DeepSeek P1-5): extract published values from the spec .md ----------
# The script must fail if a published hex in the doc is edited. Resolve the wire
# spec (newest wire/ajp1-wire-v*.md next to this script), slice sections 15.x,
# and regex-extract the published hex strings. Every extraction below is later
# asserted against the independently computed value.
import os, glob, re
def _doc_path():
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.path.join(here, ".."), os.getcwd()):
        cands = glob.glob(os.path.join(base, "wire", "ajp1-wire-v*.md"))
        if cands:
            def ver(p):
                m = re.search(r"v(\d+)\.(\d+)\.(\d+)\.md$", p)
                return tuple(map(int, m.groups())) if m else (0, 0, 0)
            return max(cands, key=ver)
    raise SystemExit("wire spec .md not found (looked in wire/ next to tools/ and cwd)")
_DOC = open(_doc_path(), encoding="utf-8").read()
def _sec(n):
    start = _DOC.find(f"### 15.{n} ")
    assert start >= 0, f"section 15.{n} not found in spec"
    nxt = _DOC.find("### 15.", start + 1)
    return _DOC[start:] if nxt < 0 else _DOC[start:nxt]
def _grab(section, pat):
    m = re.search(pat, section)
    assert m, f"pattern {pat!r} not found in spec section"
    return m.group(1)
_PRE = _DOC[:_DOC.find("### 15.1 ")]  # section 15 preamble: common inputs
DOC = {
  "V1_KEY":    _grab(_sec(1),  r"Key_Up\s+: ([0-9A-F]{32})"),
  "V1_CBOR":   _grab(_sec(1),  r"CBOR fall : ([0-9A-F]+)"),
  "V1_FRAME":  _grab(_sec(1),  r"full frame: ([0-9A-F]+)"),
  "V1_HKDF_INFO": _grab(_sec(1), r"HKDF Info : ([0-9A-F]+)"),
  "V1_HKDF_PRK": _grab(_sec(1),  r"HKDF PRK  : ([0-9A-F]{64})"),
  "V1_NONCE":  _grab(_sec(1),  r"Nonce     : ([0-9A-F]+)"),
  "V1_CT":     _grab(_sec(1),  r"ciphertext: ([0-9A-F]+)"),
  "V1_TAG":    _grab(_sec(1),  r"tag       : ([0-9A-F]{32})"),
  "V1_HDR":    _grab(_sec(1),  r"header    : ([0-9A-F]+) \("),
  "V2_FRAME":  _grab(_sec(2),  r"full frame: ([0-9A-F]+)"),
  "V2_PAYLOAD": _grab(_sec(2), r"ACK payload: ([0-9A-F]+) \("),
  "V2_HKDF_INFO": _grab(_sec(2), r"HKDF Info : ([0-9A-F]+)"),
  "V2_HKDF_PRK": _grab(_sec(2),  r"HKDF PRK  : ([0-9A-F]{64})"),
  "V2_KEY_DOWN": _grab(_sec(2),  r"Key_Down  : ([0-9A-F]{32})"),
  "V2_NONCE":  _grab(_sec(2),  r"Nonce     : ([0-9A-F]+)"),
  "V2_CT":     _grab(_sec(2),  r"ciphertext: ([0-9A-F]+)"),
  "V2_TAG":    _grab(_sec(2),  r"tag       : ([0-9A-F]{32})"),
  "V2_HDR":    _grab(_sec(2),  r"header    : ([0-9A-F]+) \("),
  "V3_CERT":   _grab(_sec(3),  r"cert \(120B\): ([0-9A-F]+)"),
  "V3_HDR":    _grab(_sec(3),  r"header    : ([0-9A-F]+)"),
  "V3_SIG":    _grab(_sec(3),  r"signature : ([0-9A-F]+)"),
  "V3_CA_PUB": _grab(_sec(3),  r"CA Ed25519 pubkey : ([0-9A-F]{64})"),
  "V3_HUB_PUB": _grab(_sec(3), r"hub Ed25519 pubkey: ([0-9A-F]{64})"),
  # V4 (section 15.4): every published intermediate
  "V4_S":      _grab(_sec(4),  r"X25519 shared : ([0-9A-F]{64})"),
  "V4_PREFIX": _grab(_sec(4),  r"PREFIX \(19B\)  : ([0-9A-F]+)"),
  "V4_M1":     _grab(_sec(4),  r"M1 frame \(68B\): ([0-9A-F]+)"),
  "V4_M1B":    _grab(_sec(4),  r"M1b frame \(139B\): ([0-9A-F]+)"),
  "V4_M2":     _grab(_sec(4),  r"M2 frame \(165B\): ([0-9A-F]+)"),
  "V4_M2B":    _grab(_sec(4),  r"M2b frame \(139B\): ([0-9A-F]+)"),
  "V4_TRANSCRIPT": _grab(_sec(4), r"Transcript\s+: ([0-9A-F]+)"),
  "V4_TH":     _grab(_sec(4),  r"transcript hash: ([0-9A-F]{64})"),
  "V4_KH":     _grab(_sec(4),  r"K_handshake\s+: ([0-9A-F]{32})"),
  "V4_FKD":    _grab(_sec(4),  r"FK_dev\s+: ([0-9A-F]{32})"),
  "V4_FKH":    _grab(_sec(4),  r"FK_hub\s+: ([0-9A-F]{32})"),
  "V4_FD":     _grab(_sec(4),  r"Finished_dev\s+: ([0-9A-F]{32})"),
  "V4_FH":     _grab(_sec(4),  r"Finished_hub\s+: ([0-9A-F]{32})"),
  "V4_DK":     _grab(_sec(4),  r"DeviceKey\s+: ([0-9A-F]{64})"),
  "V4_M3":     _grab(_sec(4),  r"M3 \(Finish_Dev, 115B\): ([0-9A-F]+)"),
  "V4_M3CT":   _grab(_sec(4),  r"M3 ciphertext : ([0-9A-F]+)"),
  "V4_M3TAG":  _grab(_sec(4),  r"M3 tag\s+: ([0-9A-F]{32})"),
  "V4_M4":     _grab(_sec(4),  r"M4 \(Finish_Hub, 75B\): ([0-9A-F]+)"),
  "V4_M4CT":   _grab(_sec(4),  r"M4 ciphertext : ([0-9A-F]+)"),
  "V4_M4TAG":  _grab(_sec(4),  r"M4 tag\s+: ([0-9A-F]{32})"),
  # V5 (section 15.5)
  "V5_OUTER":  _grab(_sec(5),  r"outer frame  : ([0-9A-F]+)"),
  "V5_KEY":    _grab(_sec(5),  r"relay Key_Up : ([0-9A-F]{32})"),
  "V5_HDR":    _grab(_sec(5),  r"outer header : ([0-9A-F]+) \("),
  # V6 (section 15.6): every published intermediate
  "V6_W0":     _grab(_sec(6),  r"w0\s+: ([0-9A-F]{64})"),
  "V6_W1":     _grab(_sec(6),  r"w1\s+: ([0-9A-F]{64})"),
  "V6_L":      _grab(_sec(6),  r"L \(w1\*P\)\s+: ([0-9A-F]+)"),
  "V6_PA":     _grab(_sec(6),  r"pA \(65B\)\s+: ([0-9A-F]+)"),
  "V6_PB":     _grab(_sec(6),  r"pB \(65B\)\s+: ([0-9A-F]+)"),
  "V6_Z":      _grab(_sec(6),  r"\nZ\s+: ([0-9A-F]+)"),
  "V6_V":      _grab(_sec(6),  r"\nV\s+: ([0-9A-F]+)"),
  "V6_TTHASH": _grab(_sec(6),  r"SPAKE2\+ TT hash: ([0-9A-F]{64})"),
  "V6_KMAIN":  _grab(_sec(6),  r"K_main\s+: ([0-9A-F]{64})"),
  "V6_S":      _grab(_sec(6),  r"K_shared \(S\)\s+: ([0-9A-F]{64})"),
  "V6_CP":     _grab(_sec(6),  r"confirmP\s+: ([0-9A-F]{64})"),
  "V6_CV":     _grab(_sec(6),  r"confirmV\s+: ([0-9A-F]{64})"),
  "V6_M1":     _grab(_sec(6),  r"M1 frame \(101B\): ([0-9A-F]+)"),
  "V6_M2":     _grab(_sec(6),  r"M2 frame \(198B\): ([0-9A-F]+)"),
  "V6_TRANSCRIPT": _grab(_sec(6), r"Transcript\s+: ([0-9A-F]+)"),
  "V6_TH":     _grab(_sec(6),  r"transcript hash: ([0-9A-F]{64})"),
  "V6_KH":     _grab(_sec(6),  r"K_handshake\s+: ([0-9A-F]{32})"),
  "V6_FKD":    _grab(_sec(6),  r"FK_dev\s+: ([0-9A-F]{32})"),
  "V6_FKH":    _grab(_sec(6),  r"FK_hub\s+: ([0-9A-F]{32})"),
  "V6_FD":     _grab(_sec(6),  r"Finished_dev\s+: ([0-9A-F]{32})"),
  "V6_FH":     _grab(_sec(6),  r"Finished_hub\s+: ([0-9A-F]{32})"),
  "V6_DK":     _grab(_sec(6),  r"DeviceKey\s+: ([0-9A-F]{64})"),
  "V6_M3":     _grab(_sec(6),  r"M3 \(Finish_Dev, 51B\): ([0-9A-F]+)"),
  "V6_M4":     _grab(_sec(6),  r"M4 \(Finish_Hub, 75B\): ([0-9A-F]+)"),
  # V6 wrong password lives in section 15.8 (failure-scenario table)
  "V6_WRONG":  _grab(_sec(8),  r"双方算出的 `K_shared` 不同：设备 `([0-9A-F]{64})`"),
  "V6_S8":     _grab(_sec(8),  r"不同：设备 `[0-9A-F]{64}`，音箱 `([0-9A-F]{64})`"),
  # V7 (section 15.7)
  "V7_REQ":    _grab(_sec(7),  r"req frame \(85B\): ([0-9A-F]+)"),
  "V7_REP":    _grab(_sec(7),  r"rep frame \(66B\): ([0-9A-F]+)"),
  "V7_KD_OLD": _grab(_sec(7),  r"Key_Down old : ([0-9A-F]{32})"),
  "V7_KU_NEW": _grab(_sec(7),  r"Key_Up new\s+: ([0-9A-F]{32})"),
  "V7_KD_NEW": _grab(_sec(7),  r"Key_Down new : ([0-9A-F]{32})"),
  "V7_HMAC_REQ": _grab(_sec(7), r"HMAC req\s+: ([0-9A-F]{32})"),
  "V7_HMAC_REP": _grab(_sec(7), r"HMAC rep\s+: ([0-9A-F]{32})"),
  "V7_REQ_CBOR": _grab(_sec(7), r"req CBOR \(51B\): ([0-9A-F]+)"),
  "V7_REP_CBOR": _grab(_sec(7), r"rep CBOR \(32B\): ([0-9A-F]+)"),
  "V7_REQ_CT": _grab(_sec(7),  r"req ct\s+: ([0-9A-F]+)"),
  "V7_REQ_TAG": _grab(_sec(7), r"req tag\s+: ([0-9A-F]{32})"),
  "V7_REP_CT": _grab(_sec(7),  r"rep ct\s+: ([0-9A-F]+)"),
  "V7_REP_TAG": _grab(_sec(7), r"rep tag\s+: ([0-9A-F]{32})"),
  # V8 (section 15.9)
  "V8_ACK":    _grab(_sec(9),  r"ACK \(peer_epoch=0, 46B\): ([0-9A-F]+)"),
  "V8_ACK_PAYLOAD": _grab(_sec(9), r"ACK payload \(12B\): ([0-9A-F]+) \("),
  "V8_ACK_HDR": _grab(_sec(9), r"ACK \(peer_epoch=0, 46B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V8_ACK_CT": _grab(_sec(9),  r"ACK payload \(12B\): [0-9A-F]+ \([^)]*\)\n  ct : ([0-9A-F]+)"),
  "V8_ACK_TAG": _grab(_sec(9), r"ACK payload \(12B\): [0-9A-F]+ \([^)]*\)\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  "V8_RESEND": _grab(_sec(9),  r"resend \(66B\): ([0-9A-F]+)"),
  "V8_RESEND_CT": _grab(_sec(9), r"plaintext == 向量 7 回复 CBOR \(32B\): [0-9A-F]+\n  ct : ([0-9A-F]+)"),
  "V8_RESEND_TAG": _grab(_sec(9), r"plaintext == 向量 7 回复 CBOR \(32B\): [0-9A-F]+\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  "V8_PLAINTEXT": _grab(_sec(9), r"plaintext == 向量 7 回复 CBOR \(32B\): ([0-9A-F]+)"),
  "V8_RESEND_HDR": _grab(_sec(9), r"resend \(66B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  # V9 (section 15.10)
  "V9_FRAME":  _grab(_sec(10), r"ACK frame \(97B\): ([0-9A-F]+)"),
  "V9_PAYLOAD": _grab(_sec(10), r"ACK payload \(63B\): ([0-9A-F]+) \("),
  "V9_HDR":    _grab(_sec(10), r"ACK frame \(97B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V9_CT":     _grab(_sec(10), r"  ct : ([0-9A-F]+)"),
  "V9_TAG":    _grab(_sec(10), r"  tag: ([0-9A-F]{32})"),
  # V10 (section 15.11)
  "V10_INNER": _grab(_sec(11), r"inner frame \(46B\): ([0-9A-F]+)"),
  "V10_OUTER": _grab(_sec(11), r"outer frame \(80B\): ([0-9A-F]+)"),
  "V10_KEY":   _grab(_sec(11), r"SessionKey_Down`（方向下行、hub_boot=7、epoch=0）`([0-9A-F]{32})`"),
  "V10_INNER_HDR": _grab(_sec(11), r"inner frame \(46B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V10_INNER_CT": _grab(_sec(11), r"inner frame \(46B\): [0-9A-F]+\n  header: [0-9A-F]+ \([^)]*\)\n  ct : ([0-9A-F]+)"),
  "V10_INNER_TAG": _grab(_sec(11), r"inner frame \(46B\): [0-9A-F]+\n  header: [0-9A-F]+ \([^)]*\)\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  "V10_OUTER_HDR": _grab(_sec(11), r"outer frame \(80B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V10_OUTER_CT": _grab(_sec(11), r"outer frame \(80B\): [0-9A-F]+\n  header: [0-9A-F]+ \([^)]*\)\n  ct : ([0-9A-F]+)"),
  "V10_OUTER_TAG": _grab(_sec(11), r"outer frame \(80B\): [0-9A-F]+\n  header: [0-9A-F]+ \([^)]*\)\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  # V11 (section 15.12)
  "V11_BUS":   _grab(_sec(12), r"business frame \(55B\): ([0-9A-F]+)"),
  "V11_HMAC":  _grab(_sec(12), r"rekey_hmac \(boot=4 key\): ([0-9A-F]{32})"),
  "V11_RES":   _grab(_sec(12), r"resend \(66B\): ([0-9A-F]+)"),
  "V11_ACK":   _grab(_sec(12), r"hub ACK \(peer_epoch=1, 46B\): ([0-9A-F]+)"),
  "V11_KEY_UP": _grab(_sec(12), r"SessionKey_Up \(boot=4, epoch=1\): ([0-9A-F]{32})"),
  "V11_CBOR":  _grab(_sec(12), r"heartbeat CBOR \(21B\): ([0-9A-F]+)"),
  "V11_BUS_HDR": _grab(_sec(12), r"business frame \(55B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V11_BUS_CT": _grab(_sec(12), r"heartbeat CBOR \(21B\): [0-9A-F]+\n  ct : ([0-9A-F]+)"),
  "V11_BUS_TAG": _grab(_sec(12), r"heartbeat CBOR \(21B\): [0-9A-F]+\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  "V11_RES_HDR": _grab(_sec(12), r"resend \(66B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V11_RES_PLAIN": _grab(_sec(12), r"plaintext \(32B\): ([0-9A-F]+)"),
  "V11_RES_CT": _grab(_sec(12), r"plaintext \(32B\): [0-9A-F]+\n  ct : ([0-9A-F]+)"),
  "V11_RES_TAG": _grab(_sec(12), r"plaintext \(32B\): [0-9A-F]+\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  "V11_ACK_PAYLOAD": _grab(_sec(12), r"ACK payload \(12B\): ([0-9A-F]+) \("),
  "V11_ACK_HDR": _grab(_sec(12), r"hub ACK \(peer_epoch=1, 46B\): [0-9A-F]+\n  header: ([0-9A-F]+) \("),
  "V11_ACK_CT": _grab(_sec(12), r"ACK payload \(12B\): [0-9A-F]+ \([^)]*\)\n  ct : ([0-9A-F]+)"),
  "V11_ACK_TAG": _grab(_sec(12), r"ACK payload \(12B\): [0-9A-F]+ \([^)]*\)\n  ct : [0-9A-F]+\n  tag: ([0-9A-F]{32})"),
  # V12 (section 15.13)
  "V12_PUB":   _grab(_sec(13), r"CA 公钥 `([0-9A-F]+)`"),
  "V12_BODY":  _grab(_sec(13), r"crl_body \(56B\): ([0-9A-F]+)"),
  "V12_SIG":   _grab(_sec(13), r"signature \(64B\): ([0-9A-F]+)"),
  "V12_E0":    _grab(_sec(13), r"entry\[0\] \(27B\): ([0-9A-F]+)"),
  "V12_E1":    _grab(_sec(13), r"entry\[1\] \(19B\): ([0-9A-F]+)"),
  "V12_VERSION": _grab(_sec(13), r"crl_version \(4B BE\): ([0-9A-F]{8})"),
  "V12_ISSUER": _grab(_sec(13), r"issuer_key_id \(4B\): ([0-9A-F]{8})"),
  # V13 (section 15.14)
  "V13_PRE_KEY": _grab(_sec(14), r"SessionKey_Up \(boot=0xFF05, epoch=1\): ([0-9A-F]{32})"),
  "V13_PRE_HMAC": _grab(_sec(14), r"HMAC rep\s+: ([0-9A-F]{32})"),
  "V13_PRE_CBOR": _grab(_sec(14), r"rep CBOR \(32B\): ([0-9A-F]+)"),
  "V13_PRE_FRAME": _grab(_sec(14), r"pre-wrap frame \(66B\): ([0-9A-F]+)"),
  "V13_POST_KEY": _grab(_sec(14), r"SessionKey_Up \(boot=0x0100, epoch=1\): ([0-9A-F]{32})"),
  "V13_POST_FRAME": _grab(_sec(14), r"post-wrap frame \(48B\): ([0-9A-F]+)"),
  # common inputs (section 15 preamble, before 15.1)
  "COMMON_DEVICE_KEY": _grab(_PRE, r"DeviceKey : ([0-9A-F]{64})"),
  "COMMON_HOME_ID": _grab(_PRE,    r"home_id   : ([0-9A-F]{32})"),
  "COMMON_HUB_NODE": _grab(_PRE,    r"hub_node  : ([0-9A-F]{12})"),
  "COMMON_DEV_NODE": _grab(_PRE,    r"dev_node  : ([0-9A-F]{12})"),
}
print(f"spec doc: {_doc_path()} (extracted {len(DOC)} published values)")
# doc extraction (v0.4.9): common inputs from the section 15 preamble
assert hx(DEV_KEY) == DOC["COMMON_DEVICE_KEY"]
assert hx(HOME) == DOC["COMMON_HOME_ID"]
assert hx(HUB_NODE) == DOC["COMMON_HUB_NODE"]  # doc extraction (v0.4.10)
assert hx(DEV_NODE) == DOC["COMMON_DEV_NODE"]  # doc extraction (v0.4.10)

# ---------- Vector 1 (unchanged) ----------
cbor_fall = cbor2.dumps({0: 0, 1: 3, 2: {0: 0, 1: 92}, 3: 3}, canonical=True)
assert cbor_fall.hex().upper() == "A40000010302A2000001185C0303"
k_up, info_up = session_key(0, 3)
h1 = hdr(0x13, 0x0E, DEV_NODE, 3, 128, len(cbor_fall))
nonce1 = DEV_NODE + (3).to_bytes(2, "big") + (128).to_bytes(4, "big")
ct1, tag1 = aead_enc(k_up, nonce1, h1, cbor_fall)
assert (h1 + ct1 + tag1).hex().upper() == "4A130E01246F28ABCDEF000300000080000E7C4CB93B70708C03F956F19507EE9789794164640896A2E298DB095D1363"
assert hx(k_up) == DOC["V1_KEY"]  # doc extraction (v0.4.6: V1 now pinned to the .md)
assert hx(cbor_fall) == DOC["V1_CBOR"]
assert (h1 + ct1 + tag1).hex().upper() == DOC["V1_FRAME"]
# doc extraction (v0.4.9): split ct/tag, Nonce, HKDF Info/PRK
prk1 = hmac_mod.new(SALT, DEV_KEY, hashlib.sha256).digest()
assert hx(info_up) == DOC["V1_HKDF_INFO"]
assert hx(prk1) == DOC["V1_HKDF_PRK"]
assert hx(nonce1) == DOC["V1_NONCE"]
assert hx(ct1) == DOC["V1_CT"]
assert hx(tag1) == DOC["V1_TAG"]
assert hx(h1) == DOC["V1_HDR"]  # doc extraction (v0.4.9): standalone header line
print("V1 OK (unchanged)")

# ---------- Vector 2 (unchanged) ----------
k_down, info_down = session_key(1, 7)
# v0.4.4: ACK fixed part 12B (was 10B): ack_seq(4) + ack_boot(2) + delivery_status(1)
# + error_code(1) + peer_epoch(2, NEW: hub's view of the device epoch) + new_channel(1)
# + pending_cmd_len(1). peer_epoch=0 here (device at epoch 0).
ack = bytes.fromhex("000000800003010000000000")
assert len(ack) == 12
h2 = hdr(0x14, 0x16, DEV_NODE, 7, 42, len(ack))
nonce2 = DEV_NODE + (7).to_bytes(2, "big") + (42).to_bytes(4, "big")
ct2, tag2 = aead_enc(k_down, nonce2, h2, ack)
V2_FRAME = (h2 + ct2 + tag2).hex().upper()
print("V2 frame  :", V2_FRAME, f"({len(h2 + ct2 + tag2)}B)")
print("V2 OK (peer_epoch, fixed part 12B)")
# v0.4.4 literal assertion (DeepSeek P0-1): published V2 frame, 46B
assert V2_FRAME == "4A141601246F28ABCDEF00070000002A000CE19FFF4A3ECE36168BAD33C3E0922828EE7BEADEF1479EC51BD45BBD"
assert V2_FRAME == DOC["V2_FRAME"]  # doc extraction (P1-5)
assert hx(ack) == DOC["V2_PAYLOAD"]  # doc extraction (v0.4.7)
# doc extraction (v0.4.9): split ct/tag, Nonce, HKDF Info/PRK, Key_Down
assert hx(info_down) == DOC["V2_HKDF_INFO"]
assert hx(prk1) == DOC["V2_HKDF_PRK"]
assert hx(k_down) == DOC["V2_KEY_DOWN"]
assert hx(nonce2) == DOC["V2_NONCE"]
assert hx(ct2) == DOC["V2_CT"]
assert hx(tag2) == DOC["V2_TAG"]
assert hx(h2) == DOC["V2_HDR"]  # doc extraction (v0.4.9): standalone header line
assert V2_FRAME != "4A141601246F28ABCDEF00070000002A000AE19FFF4A3ECE36168BADBEFABA7E6312926621759D28C9713935"  # v0.4.3 10B ACK must NOT match

# ---------- Vector 3 (v0.4.3: cert 120B with not_before; beacon 205B, len=123) ----------
ca_priv = Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
hub_priv = Ed25519PrivateKey.from_private_bytes(bytes(range(0x20, 0x40)))
hub_cert = cert(hub_priv.public_key().public_bytes_raw(), 6, 1, 1, 0x70000000, ca_priv, 0x00000000)
assert len(hub_cert) == 120
assert hub_cert.hex().upper().startswith("43430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD7060000000100000000000000017000000000000000")
# full beacon frame: header(len=123) + payload(06 00 07) + cert(120B) + Ed25519 sig(64B)
b3_pay = bytes([0x06, 0x00, 0x07])  # channel=6, pair_window=0, cap=0x07
b3_hdr = hdr(0x10, 0x00, HUB_NODE, 7, 1000, 123)
b3_sig = hub_priv.sign(b3_hdr + b3_pay + hub_cert)
hub_priv.public_key().verify(b3_sig, b3_hdr + b3_pay + hub_cert)
b3_frame = b3_hdr + b3_pay + hub_cert + b3_sig
assert len(b3_frame) == 205
print("V3 OK (cert 120B, beacon 205B)")
print("  cert (120B):", hx(hub_cert))
print("  header     :", hx(b3_hdr))
print("  signature  :", hx(b3_sig))
print("  beacon total:", len(b3_frame), "bytes")
# v0.4.4 literal assertions: full cert, full beacon frame, signature
assert hx(hub_cert) == "43430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F105"
assert hx(b3_sig) == "0CB8EB6E08A3FD881881D115EDB014F7D824F3843DF6A4B2A59B77E9992B6FE630BB269A83566A6B1758AAA16FF50B4550FE85DCCECDEE6E0FA385507519940A"
assert hx(hub_cert) == DOC["V3_CERT"]  # doc extraction (v0.4.6: V3 now pinned to the .md)
assert hx(b3_hdr) == DOC["V3_HDR"]
assert hx(b3_sig) == DOC["V3_SIG"]
# doc extraction (v0.4.9): the two Ed25519 pubkeys
assert hx(ca_priv.public_key().public_bytes_raw()) == DOC["V3_CA_PUB"]
assert hx(hub_priv.public_key().public_bytes_raw()) == DOC["V3_HUB_PUB"]
assert hx(b3_frame) == "4A100001246F28ABCDF00007000003E8007B06000743430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F1050CB8EB6E08A3FD881881D115EDB014F7D824F3843DF6A4B2A59B77E9992B6FE630BB269A83566A6B1758AAA16FF50B4550FE85DCCECDEE6E0FA385507519940A"

# ---------- Vector 4 (L1, NEW transcript + subtype + schema byte) ----------
dev_x_priv = X25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
hub_x_priv = X25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
dev_x_pub = dev_x_priv.public_key().public_bytes_raw()
hub_x_pub = hub_x_priv.public_key().public_bytes_raw()
S = dev_x_priv.exchange(hub_x_priv.public_key())
dev_ed_priv = Ed25519PrivateKey.from_private_bytes(bytes([0x55]) * 32)
dev_cert = cert(dev_ed_priv.public_key().public_bytes_raw(), 0, 1, 1, 0x70000000, ca_priv, 0x00000000)
assert len(dev_cert) == 120
DEV_RAND = bytes([0xAA]) * 16
HUB_RAND = bytes([0xBB]) * 16
SCHEMA = 1
# M1: subtype 0x00 + dev X25519 pub + dev rand + level 1
m1_pay = bytes([0x00]) + dev_x_pub + DEV_RAND + bytes([0x01])
m1_hdr = hdr(0x12, 0x00, DEV_MAC, 3, 0, len(m1_pay))
m1_frame = m1_hdr + m1_pay
# M1b: subtype 0x01 + dev cert
m1b_pay = bytes([0x01]) + dev_cert
m1b_hdr = hdr(0x12, 0x00, DEV_MAC, 3, 1, len(m1b_pay))
m1b_frame = m1b_hdr + m1b_pay
# M2 fields: hub X25519 pub + hub rand + hub pubkey + schema + accepted_level(1)
m2_fields = hub_x_pub + HUB_RAND + hub_priv.public_key().public_bytes_raw() + bytes([SCHEMA]) + bytes([0x01])
m2_hdr = hdr(0x12, 0x10, DEV_MAC, 7, 0, 1 + len(m2_fields) + 64)
assert hub_priv.public_key().public_bytes_raw() == hub_cert[3:35], "M2 pubkey must == M2b cert pubkey"
# canonical transcript prefix
PREFIX = b"AJP1" + bytes([0x01, 0x01, 0x01]) + DEV_MAC + HUB_NODE  # version, suite 0x01, level 1
assert len(PREFIX) == 19
sig_input = hashlib.sha256(PREFIX + lp(m1_frame) + lp(m1b_frame) + lp(m2_hdr + bytes([0x02]) + m2_fields)).digest()  # v0.4.4: M2 segment 101B, subtype included
hub_sig = hub_priv.sign(sig_input)
m2_pay = bytes([0x02]) + m2_fields + hub_sig
m2_frame = m2_hdr + m2_pay
# M2b: subtype 0x03 + hub cert
m2b_pay = bytes([0x03]) + hub_cert
m2b_hdr = hdr(0x12, 0x10, DEV_MAC, 7, 1, len(m2b_pay))
m2b_frame = m2b_hdr + m2b_pay
# transcript
TRANSCRIPT = PREFIX + lp(m1_frame) + lp(m1b_frame) + lp(m2_hdr + bytes([0x02]) + m2_fields) + lp(m2b_frame)  # v0.4.4: 474B
TH = hashlib.sha256(TRANSCRIPT).digest()
K_HS = hkdf(S, b"AJP1-HS-V1", b"hs" + TH, 16)
FK_DEV = hkdf(S, b"AJP1-HS-V1", b"fk-dev" + TH, 16)
FK_HUB = hkdf(S, b"AJP1-HS-V1", b"fk-hub" + TH, 16)
FIN_DEV = hmac_mod.new(FK_DEV, TH, hashlib.sha256).digest()[:16]
FIN_HUB = hmac_mod.new(FK_HUB, TH, hashlib.sha256).digest()[:16]
DK = hkdf(S, b"AJP1-DK-V1", b"dk" + TH + DEV_NODE + HOME, 32)
# verify hub signature + device signature round-trip
hub_priv.public_key().verify(hub_sig, sig_input)
dev_sig = dev_ed_priv.sign(TH)
dev_ed_priv.public_key().verify(dev_sig, TH)
# M3: subtype 0x04 + AEAD(Finished_dev || Device_Auth sig); boot=0, seq=0, AAD=header||subtype
m3_pt = FIN_DEV + dev_sig
m3_hdr = hdr(0x12, 0x00, DEV_MAC, 0, 0, 1 + len(m3_pt))
m3_ct, m3_tag = aead_enc(K_HS, DEV_MAC + (0).to_bytes(2, "big") + (0).to_bytes(4, "big"), m3_hdr + bytes([0x04]), m3_pt)
m3_frame = m3_hdr + bytes([0x04]) + m3_ct + m3_tag
pt3 = aead_dec(K_HS, DEV_MAC + (0).to_bytes(2, "big") + (0).to_bytes(4, "big"), m3_hdr + bytes([0x04]), m3_ct, m3_tag)
assert pt3 == m3_pt
# M4: subtype 0x05 + AEAD(home_id || dev_node_id || key_epoch || Finished_hub); boot=0, seq=1
m4_pt = HOME + DEV_NODE + (0).to_bytes(2, "big") + FIN_HUB
m4_hdr = hdr(0x12, 0x10, DEV_MAC, 0, 1, 1 + len(m4_pt))
m4_ct, m4_tag = aead_enc(K_HS, DEV_MAC + (0).to_bytes(2, "big") + (1).to_bytes(4, "big"), m4_hdr + bytes([0x05]), m4_pt)
m4_frame = m4_hdr + bytes([0x05]) + m4_ct + m4_tag
pt4 = aead_dec(K_HS, DEV_MAC + (0).to_bytes(2, "big") + (1).to_bytes(4, "big"), m4_hdr + bytes([0x05]), m4_ct, m4_tag)
assert pt4 == m4_pt
print("V4 OK (M2 segment 101B, transcript 474B)")
print("  Transcript len:", len(TRANSCRIPT))
print("  S          :", hx(S))
print("  PREFIX     :", hx(PREFIX))
print("  M1 frame   :", hx(m1_frame))
print("  M1b frame  :", hx(m1b_frame))
print("  M2 frame   :", hx(m2_frame))
print("  M2b frame  :", hx(m2b_frame))
print("  Transcript :", hx(TRANSCRIPT))
print("  TH         :", hx(TH))
print("  K_HS       :", hx(K_HS))
print("  FK_dev     :", hx(FK_DEV))
print("  FK_hub     :", hx(FK_HUB))
print("  Fin_dev    :", hx(FIN_DEV))
print("  Fin_hub    :", hx(FIN_HUB))
print("  DeviceKey  :", hx(DK))
print("  M3 frame   :", hx(m3_frame), f"({len(m3_frame)}B)")
print("  M4 frame   :", hx(m4_frame), f"({len(m4_frame)}B)")
print("  M3 ct      :", hx(m3_ct))
print("  M3 tag     :", hx(m3_tag))
print("  M4 ct      :", hx(m4_ct))
print("  M4 tag     :", hx(m4_tag))

# v0.4.4 literal assertions (DeepSeek P0-1): every published V4 value
assert hx(TRANSCRIPT) == "414A5031010101246F28ABCDEF246F28ABCDF000444A120001246F28ABCDEF0003000000000032007B4E909BBE7FFE44C465A220037D608EE35897D31EF972F07F74892CB0F73F13AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA01008B4A120001246F28ABCDEF000300000001007901434301C6822637C7D310EC57627BE00BA259D253749F4AAF644470CFFBE53A35F732420000000001000000000000000170000000000000006671C4CC635D908E8F34F8C48282446E7AD26C273A452D2A1F4DCE93FA1FF3A287AAF2C918AD5F3A5BE4B5C14CDFCF7C2F5E7DF90B45E627A8CD59C4DF4F160F00654A121001246F28ABCDEF0007000000000093020FAA684ED28867B97F4A6A2DEE5DF8CE974E76B7018E3F22A1C4CF2678570F20BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70101008B4A121001246F28ABCDEF00070000000100790343430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000000000000EFB73AF0F773EF552F0916C78C469408D9C2B9F756DF0781E4B63AE43A722FDD760310EEE27209C077BE98EEBCC98278B741F7517C82C9F445B561E6C36F105"
assert len(TRANSCRIPT) == 474
assert hx(TH) == "732D03BEF84E51212E8DB6CCB9367519928D6AA24FACEA6E63D893BA86E256D2"
assert hx(K_HS) == "4B224A0D2FB3DEF788C4090EB5238359"
assert hx(FK_DEV) == "3736250D2AAD19B98ED739ECDDCD2791"
assert hx(FK_HUB) == "7E99D4E71AA9D4B5755F5E2D466CA336"
assert hx(FIN_DEV) == "B2E37F403A9A071EE0B280D38AEF0520"
assert hx(FIN_HUB) == "391073E92DBA01BE11096ABF99F4D034"
assert hx(DK) == "CDBDB3B40D3E61DBE6A33D77B3813B0874892EFA7751ED6D21A009DC37541D9E"
assert hx(m2_frame) == "4A121001246F28ABCDEF0007000000000093020FAA684ED28867B97F4A6A2DEE5DF8CE974E76B7018E3F22A1C4CF2678570F20BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD701015B154F4F65C17539F4F75C81428F01966AA416341D8851BFE611370BEF29EF9BD286C2930F00A6CD99D826F568079671F4CE4434F36BB4D1B09F783E85E03400"
assert hx(m3_frame) == "4A120001246F28ABCDEF000000000000005104FF9B51E92FDEC27DDE14D26BA18238EFC498D31534A9D46324A44F28262F13F1DAC361D803DA1CAC4D6E2951F7E198C20C5DB81B78E6B4ECB9C324175DAEF87F47BB6AF2AFF916CBC7211F9871638968C6D83676BE5A5262114C4144E365E345"
assert hx(m4_frame) == "4A121001246F28ABCDEF0000000000010029052216CAB3EBC80D911F2888941E23FD7B783C183DAD8022DBC0C2E3ADD1BF6C5864043CD093A7FB79707EAA559E67519C2DDDB5FB6334E94C"
# negative test: the OLD 100B M2-segment reading (subtype excluded) must NOT
# reproduce the published TH -- this pins the v0.4.4 101B decision.
TH_100B = hashlib.sha256(PREFIX + lp(m1_frame) + lp(m1b_frame) + lp(m2_hdr + m2_fields) + lp(m2b_frame)).digest()
assert TH_100B != TH, "100B M2 segment must not reproduce published TH"
assert hx(TH) == DOC["V4_TH"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): every other published V4 intermediate
assert hx(S) == DOC["V4_S"]
assert hx(PREFIX) == DOC["V4_PREFIX"]
assert hx(m1_frame) == DOC["V4_M1"]
assert hx(m1b_frame) == DOC["V4_M1B"]
assert hx(m2_frame) == DOC["V4_M2"]
assert hx(m2b_frame) == DOC["V4_M2B"]
assert hx(TRANSCRIPT) == DOC["V4_TRANSCRIPT"]
assert hx(K_HS) == DOC["V4_KH"]
assert hx(FK_DEV) == DOC["V4_FKD"]
assert hx(FK_HUB) == DOC["V4_FKH"]
assert hx(FIN_DEV) == DOC["V4_FD"]
assert hx(FIN_HUB) == DOC["V4_FH"]
assert hx(DK) == DOC["V4_DK"]
assert hx(m3_frame) == DOC["V4_M3"]
assert hx(m3_ct) == DOC["V4_M3CT"]
assert hx(m3_tag) == DOC["V4_M3TAG"]
assert hx(m4_frame) == DOC["V4_M4"]
assert hx(m4_ct) == DOC["V4_M4CT"]
assert hx(m4_tag) == DOC["V4_M4TAG"]
print("V4 literals + negative test OK")

# ---------- Vector 5 (unchanged) ----------
relay_key, _ = session_key(0, 5)  # placeholder: relay uses its own DeviceKey in real run; v0.4.1 value reused below
# recompute exactly as v0.4.1: relay DeviceKey 33..33
RELAY_KEY = bytes([0x33]) * 32
RELAY_NODE = bytes.fromhex("246F28ABCD01")
rinfo = b"AJP1" + bytes([0x01]) + HOME + HUB_NODE + RELAY_NODE + bytes([0x00]) + (5).to_bytes(2, "big") + (0).to_bytes(2, "big")
rk = hkdf(RELAY_KEY, SALT, rinfo, 16)
inner = h1 + ct1 + tag1
# v0.4.5: outer flags 0x0E -> 0x06. The frozen flags table (section 2, Relay row)
# says bit3=0 (outer frames never request ACK); v0.4.1-v0.4.4 copied the inner
# Data frame's flags (0x0E) onto the outer frame. Inner frame, key, Nonce
# unchanged; ciphertext identical, tag changes with the AAD.
oh = hdr(0x16, 0x06, RELAY_NODE, 5, 77, len(inner))
oct_, otag = aead_enc(rk, RELAY_NODE + (5).to_bytes(2, "big") + (77).to_bytes(4, "big"), oh, inner)
assert (oh + oct_ + otag).hex().upper() == "4A160601246F28ABCD0100050000004D003087FD7F9D4862F37CED97E789235450A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779EB84AE852EE8FE1B0D8DE136F79779A1800DE"
assert (oh + oct_ + otag).hex().upper() == DOC["V5_OUTER"]  # doc extraction (P1-5)
assert hx(rk) == DOC["V5_KEY"]  # doc extraction (v0.4.7)
assert hx(oh) == DOC["V5_HDR"]  # doc extraction (v0.4.7)
print("V5 OK (outer flags fixed 0x0E -> 0x06)")

# ---------- Vector 6 (L2 SPAKE2+, password 1234) ----------
PW, IDP, IDV, CTX = b"1234", DEV_MAC, HUB_NODE, b"AJP1-SPAKE2-V1"
pbkdf_in = _len8le(PW) + PW + _len8le(IDP) + IDP + _len8le(IDV) + IDV
dk2 = hashlib.pbkdf2_hmac("sha256", pbkdf_in, b"AJP1-SPAKE2-SALT-V1", 4096, 80)
w0 = int.from_bytes(dk2[:40], "big") % N256
w1 = int.from_bytes(dk2[40:], "big") % N256
xa = int.from_bytes(bytes([0x11]) * 32, "big")
ya = int.from_bytes(bytes([0x22]) * 32, "big")
r6 = spake2p(w0, w1, xa, ya, IDP, IDV, CTX)
S6 = r6["k_shared"]
# L2 M1: subtype 0x00 + pA(65) + dev rand + level 2
m1b6_pay = bytes([0x00]) + _uncomp(r6["X"]) + DEV_RAND + bytes([0x02])
m1b6_hdr = hdr(0x12, 0x00, DEV_MAC, 3, 0, len(m1b6_pay))
m1b6_frame = m1b6_hdr + m1b6_pay
# L2 M2 fields: pB(65) + hub rand + hub pubkey + schema + accepted_level(2)
m2f6 = _uncomp(r6["Y"]) + HUB_RAND + hub_priv.public_key().public_bytes_raw() + bytes([SCHEMA]) + bytes([0x02])
m2h6 = hdr(0x12, 0x10, DEV_MAC, 7, 0, 1 + len(m2f6) + 64)
PREFIX6 = b"AJP1" + bytes([0x01, 0x02, 0x02]) + DEV_MAC + HUB_NODE  # suite 0x02, level 2
sig6_in = hashlib.sha256(PREFIX6 + lp(m1b6_frame) + lp(m2h6 + bytes([0x02]) + m2f6)).digest()  # v0.4.4: M2 segment 134B, subtype included
hub_sig6 = hub_priv.sign(sig6_in)
m2p6 = bytes([0x02]) + m2f6 + hub_sig6
m2f6_frame = m2h6 + m2p6
hub_priv.public_key().verify(hub_sig6, sig6_in)
TRANSCRIPT6 = PREFIX6 + lp(m1b6_frame) + lp(m2h6 + bytes([0x02]) + m2f6)  # v0.4.4: 258B
TH6 = hashlib.sha256(TRANSCRIPT6).digest()
K_HS6 = hkdf(S6, b"AJP1-HS-V1", b"hs" + TH6, 16)
FKD6 = hkdf(S6, b"AJP1-HS-V1", b"fk-dev" + TH6, 16)
FKH6 = hkdf(S6, b"AJP1-HS-V1", b"fk-hub" + TH6, 16)
FIND6 = hmac_mod.new(FKD6, TH6, hashlib.sha256).digest()[:16]
FINH6 = hmac_mod.new(FKH6, TH6, hashlib.sha256).digest()[:16]
DK6 = hkdf(S6, b"AJP1-DK-V1", b"dk" + TH6 + DEV_NODE + HOME, 32)
# L2 M3: Finished_dev only (16B)
m3h6 = hdr(0x12, 0x00, DEV_MAC, 0, 0, 1 + 16)
m3c6, m3t6 = aead_enc(K_HS6, DEV_MAC + (0).to_bytes(2, "big") + (0).to_bytes(4, "big"), m3h6 + bytes([0x04]), FIND6)
m3f6 = m3h6 + bytes([0x04]) + m3c6 + m3t6
pt36 = aead_dec(K_HS6, DEV_MAC + (0).to_bytes(2, "big") + (0).to_bytes(4, "big"), m3h6 + bytes([0x04]), m3c6, m3t6)
assert pt36 == FIND6
# L2 M4: same plaintext as L1
m4p6 = HOME + DEV_NODE + (0).to_bytes(2, "big") + FINH6
m4h6 = hdr(0x12, 0x10, DEV_MAC, 0, 1, 1 + len(m4p6))
m4c6, m4t6 = aead_enc(K_HS6, DEV_MAC + (0).to_bytes(2, "big") + (1).to_bytes(4, "big"), m4h6 + bytes([0x05]), m4p6)
m4f6 = m4h6 + bytes([0x05]) + m4c6 + m4t6
pt46 = aead_dec(K_HS6, DEV_MAC + (0).to_bytes(2, "big") + (1).to_bytes(4, "big"), m4h6 + bytes([0x05]), m4c6, m4t6)
assert pt46 == m4p6
# wrong password variant
dkw = hashlib.pbkdf2_hmac("sha256", _len8le(b"1235") + b"1235" + _len8le(IDP) + IDP + _len8le(IDV) + IDV, b"AJP1-SPAKE2-SALT-V1", 4096, 80)
w0w = int.from_bytes(dkw[:40], "big") % N256
w1w = int.from_bytes(dkw[40:], "big") % N256
rw = spake2p(w0w, w1w, xa, ya, IDP, IDV, CTX)
print("V6 OK (L2 SPAKE2+, M2 segment 134B, transcript 258B)")
print("  Transcript6 len:", len(TRANSCRIPT6))
print("  w0         :", hx(w0.to_bytes(32, "big")))
print("  w1         :", hx(w1.to_bytes(32, "big")))
print("  L          :", hx(_uncomp(r6["L"])))
print("  pA (65B)   :", hx(_uncomp(r6["X"])))
print("  pB (65B)   :", hx(_uncomp(r6["Y"])))
print("  Z          :", hx(_uncomp(r6["Z"])))
print("  V          :", hx(_uncomp(r6["V"])))
print("  SPAKE2+ TT hash:", hashlib.sha256(r6["TT"]).hexdigest().upper())
print("  K_main     :", hx(r6["k_main"]))
print("  K_shared S :", hx(S6))
print("  confirmP   :", hx(r6["confirmP"]))
print("  confirmV   :", hx(r6["confirmV"]))
print("  M1 frame   :", hx(m1b6_frame))
print("  M2 frame   :", hx(m2f6_frame))
print("  Transcript :", hx(TRANSCRIPT6))
print("  TH         :", hx(TH6))
print("  K_HS       :", hx(K_HS6))
print("  FK_dev     :", hx(FKD6))
print("  FK_hub     :", hx(FKH6))
print("  Fin_dev    :", hx(FIND6))
print("  Fin_hub    :", hx(FINH6))
print("  DeviceKey  :", hx(DK6))
print("  M3 frame   :", hx(m3f6), f"({len(m3f6)}B)")
print("  M4 frame   :", hx(m4f6), f"({len(m4f6)}B)")
print("  wrong pw 1235 K_shared:", hx(rw["k_shared"]), "!= hub", hx(S6))
# v0.4.4 literal assertions (DeepSeek P0-1): every published V6 value
assert hx(TRANSCRIPT6) == "414A5031010202246F28ABCDEF246F28ABCDF000654A120001246F28ABCDEF0003000000000053000485583A85AE014AE6D11FE7B8A3FE61587A9729FDB28F18ADA61B7EBEDCE6F2A32C6488CF675072E98AC9B949D1DC5B2EA67DFB137DC80C6AD063D21D81DB6F9DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0200864A121001246F28ABCDEF00070000000000B402040750C414F101E36EEAD9B43083AF2764D49D87084FC05E65456E7D4D0A72D00580DEB99109D6CC6293C94B1019E3044A0B8CB46457C30DABC52DB2F5E4AD981ABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70102"
assert len(TRANSCRIPT6) == 258
assert hx(TH6) == "F5AE4FFA06E81F59C22492FC028599B088F0A2F0C34638C5065003D7887B2B65"
assert hx(K_HS6) == "046D704D98F75AC1A42394775431BDFF"
assert hx(FKD6) == "909871829CBE35C9E999DBFC286557ED"
assert hx(FKH6) == "F9AE001DD6930EDB6A76278C1CF6947C"
assert hx(FIND6) == "FD5087ED3DD37FFE7805A5C92EC1FCEF"
assert hx(FINH6) == "55A404BCAFEC1F9276EE1AF0882E378A"
assert hx(DK6) == "630B2881F24EEEDE43A4B3BCA72FB5CB4E0B1DC791C1121CF922BD4C00CDC951"
assert hx(m2f6_frame) == "4A121001246F28ABCDEF00070000000000B402040750C414F101E36EEAD9B43083AF2764D49D87084FC05E65456E7D4D0A72D00580DEB99109D6CC6293C94B1019E3044A0B8CB46457C30DABC52DB2F5E4AD981ABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70102F8A5C8ACA37A013DAEDE28E541D4E48EBC8C54E7F1AFCF90220456276D989C07057947FC950EADBE9CB54D7474261A537C879A8261B4511D999E26C41E5D420C"
assert hx(m3f6) == "4A120001246F28ABCDEF0000000000000011045290F7C46AEF935427AB9357F6846E81E7BFE13C5C22F23CF8AC68EDFC361179"
assert hx(m4f6) == "4A121001246F28ABCDEF000000000001002905387CA72A320A9B64622BA943CDCDB191D9A400BBECDD8040CA4BE7BCBBEFA15C86475915417DACB590EC10CC5BD2491B499E52771678A7AF"
assert hx(rw["k_shared"]) == "1BB0323868874CF3D0BBF36F6567EDA69C5941879404FD4AEDE12227E2426BB7"
assert rw["k_shared"] != S6
# negative test: the OLD 133B M2-segment reading must NOT reproduce TH6.
TH6_133B = hashlib.sha256(PREFIX6 + lp(m1b6_frame) + lp(m2h6 + m2f6)).digest()
assert TH6_133B != TH6, "133B M2 segment must not reproduce published TH6"
assert hx(TH6) == DOC["V6_TH"]  # doc extraction (P1-5)
assert w0.to_bytes(32, "big").hex().upper() == DOC["V6_W0"]  # doc extraction (P1-5): mod n, not mod p
# doc extraction (v0.4.7): every other published V6 intermediate
assert w1.to_bytes(32, "big").hex().upper() == DOC["V6_W1"]
assert hx(_uncomp(r6["L"])) == DOC["V6_L"]
assert hx(_uncomp(r6["X"])) == DOC["V6_PA"]
assert hx(_uncomp(r6["Y"])) == DOC["V6_PB"]
assert hx(_uncomp(r6["Z"])) == DOC["V6_Z"]
assert hx(_uncomp(r6["V"])) == DOC["V6_V"]
assert hashlib.sha256(r6["TT"]).hexdigest().upper() == DOC["V6_TTHASH"]
assert hx(r6["k_main"]) == DOC["V6_KMAIN"]
assert hx(S6) == DOC["V6_S"]
assert hx(r6["confirmP"]) == DOC["V6_CP"]
assert hx(r6["confirmV"]) == DOC["V6_CV"]
assert hx(m1b6_frame) == DOC["V6_M1"]
assert hx(m2f6_frame) == DOC["V6_M2"]
assert hx(TRANSCRIPT6) == DOC["V6_TRANSCRIPT"]
assert hx(K_HS6) == DOC["V6_KH"]
assert hx(FKD6) == DOC["V6_FKD"]
assert hx(FKH6) == DOC["V6_FKH"]
assert hx(FIND6) == DOC["V6_FD"]
assert hx(FINH6) == DOC["V6_FH"]
assert hx(DK6) == DOC["V6_DK"]
assert hx(m3f6) == DOC["V6_M3"]
assert hx(m4f6) == DOC["V6_M4"]
assert hx(rw["k_shared"]) == DOC["V6_WRONG"]  # wrong password, from section 15.8
assert hx(S6) == DOC["V6_S8"]  # hub side of the same 15.8 row must equal S6
print("V6 literals + negative test OK")

# ---------- Vector 7 (new in v0.4.3): Rekey command 0x45, epoch 0 -> 1 ----------
# Two-phase state machine vectors (loss / Class B): see Vectors 8/9.
# Fixed inputs: same DeviceKey/home/nodes as V1; epoch_new=1; fixed nonce.
EPOCH_NEW = 1
RK_NONCE = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
k_down_old, _ = session_key(1, 7, epoch=0)   # hub->dev, old epoch (same as V2)
k_up_new, _ = session_key(0, 3, epoch=1)     # dev->hub, new epoch
k_down_new, _ = session_key(1, 7, epoch=1)   # hub->dev, new epoch (for completeness)
assert k_down_old != k_down_new and k_up_new != session_key(0, 3, epoch=0)[0]
# request HMAC: HMAC-SHA256(old Key_Down, "rk" || epoch_new || nonce)[:16]
rk_hmac_req = hmac_mod.new(k_down_old, b"rk" + EPOCH_NEW.to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16]
# reply HMAC: HMAC-SHA256(new Key_Up, "rk-ok" || epoch_new || nonce)[:16]
rk_hmac_rep = hmac_mod.new(k_up_new, b"rk-ok" + EPOCH_NEW.to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16]
# request CBOR: {0:0 (radar), 1:0x45, 2:{26:epoch_new, 27:nonce, 28:hmac}, 3:0}
rk_req_data = {26: EPOCH_NEW, 27: RK_NONCE, 28: rk_hmac_req}
rk_req_cbor = cbor2.dumps({0: 0, 1: 0x45, 2: rk_req_data, 3: 0}, canonical=True)
# reply CBOR: {0:0, 1:0x45, 2:{26:epoch_new, 28:hmac}, 3:0}
rk_rep_data = {26: EPOCH_NEW, 28: rk_hmac_rep}
rk_rep_cbor = cbor2.dumps({0: 0, 1: 0x45, 2: rk_rep_data, 3: 0}, canonical=True)
# request frame: downlink Data, hub_boot=7, hub_seq=100, old Key_Down, old seq space
rk_req_hdr = hdr(0x13, 0x10, DEV_NODE, 7, 100, len(rk_req_cbor))
rk_req_ct, rk_req_tag = aead_enc(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (100).to_bytes(4, "big"), rk_req_hdr, rk_req_cbor)
rk_req_frame = rk_req_hdr + rk_req_ct + rk_req_tag
pt_rk_req = aead_dec(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (100).to_bytes(4, "big"), rk_req_hdr, rk_req_ct, rk_req_tag)
assert pt_rk_req == rk_req_cbor
# verify request HMAC independently (device side)
assert hmac_mod.new(k_down_old, b"rk" + EPOCH_NEW.to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16] == rk_hmac_req
# reply frame: uplink Data, boot=3, seq=0 (new epoch window), new Key_Up
rk_rep_hdr = hdr(0x13, 0x00, DEV_NODE, 3, 0, len(rk_rep_cbor))
rk_rep_ct, rk_rep_tag = aead_enc(k_up_new, DEV_NODE + (3).to_bytes(2, "big") + (0).to_bytes(4, "big"), rk_rep_hdr, rk_rep_cbor)
rk_rep_frame = rk_rep_hdr + rk_rep_ct + rk_rep_tag
pt_rk_rep = aead_dec(k_up_new, DEV_NODE + (3).to_bytes(2, "big") + (0).to_bytes(4, "big"), rk_rep_hdr, rk_rep_ct, rk_rep_tag)
assert pt_rk_rep == rk_rep_cbor
# old key must NOT decrypt the reply (epoch switch is real)
try:
    aead_dec(session_key(0, 3, epoch=0)[0], DEV_NODE + (3).to_bytes(2, "big") + (0).to_bytes(4, "big"), rk_rep_hdr, rk_rep_ct, rk_rep_tag)
    raise AssertionError("old key must not decrypt Rekey reply")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
print("V7 OK (Rekey 0x45, epoch 0 -> 1)")
print("  epoch_new  :", EPOCH_NEW)
print("  rekey_nonce:", hx(RK_NONCE))
print("  Key_Down old:", hx(k_down_old))
print("  Key_Up new :", hx(k_up_new))
print("  Key_Down new:", hx(k_down_new))
print("  HMAC req   :", hx(rk_hmac_req))
print("  HMAC rep   :", hx(rk_hmac_rep))
print("  req CBOR   :", hx(rk_req_cbor), f"({len(rk_req_cbor)}B)")
print("  rep CBOR   :", hx(rk_rep_cbor), f"({len(rk_rep_cbor)}B)")
print("  req frame  :", hx(rk_req_frame), f"({len(rk_req_frame)}B)")
print("  rep frame  :", hx(rk_rep_frame), f"({len(rk_rep_frame)}B)")
print("  req ct     :", hx(rk_req_ct))
print("  req tag    :", hx(rk_req_tag))
print("  rep ct     :", hx(rk_rep_ct))
print("  rep tag    :", hx(rk_rep_tag))
# v0.4.4 literal assertions (DeepSeek P0-1): every published V7 value
assert hx(k_down_old) == "988428239AA4ADA862624107B08E2C0B"
assert hx(k_up_new) == "58E373ECFA528EE46C0CA4548669C5C5"
assert hx(k_down_new) == "F7916E9487F972A12E64B753F274D2D2"
assert hx(rk_hmac_req) == "CC5B31A57D5C975AE24AF41733B1A7D1"
assert hx(rk_hmac_rep) == "3E47F521169A2C6FC569967401DB7BF0"
assert hx(rk_req_cbor) == "A4000001184502A3181A01181B50000102030405060708090A0B0C0D0E0F181C50CC5B31A57D5C975AE24AF41733B1A7D10300"
assert hx(rk_rep_cbor) == "A4000001184502A2181A01181C503E47F521169A2C6FC569967401DB7BF00300"
assert hx(rk_req_frame) == "4A131001246F28ABCDEF0007000000640033BE08F1AEE0107AE14FCE7C3D4A2E3F2506E4D72C20B74886590A6D731620B960F7CFFD4DD7D28947AF3C4FB0AEDAFA641985FEA7DDC91545405CEF6E45ABDA7F9C46D8"
assert hx(rk_rep_frame) == "4A130001246F28ABCDEF0003000000000020A4D2103460B1838664EF0ED62395A1CDED4259CE1008740CBFFC870853211A9011B4724A26F728798AD2BCC5B955820B"
assert hx(rk_req_frame) == DOC["V7_REQ"]  # doc extraction (P1-5)
assert hx(rk_rep_frame) == DOC["V7_REP"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): keys, HMACs, CBORs, ct/tag
assert hx(k_down_old) == DOC["V7_KD_OLD"]
assert hx(k_up_new) == DOC["V7_KU_NEW"]
assert hx(k_down_new) == DOC["V7_KD_NEW"]
assert hx(rk_hmac_req) == DOC["V7_HMAC_REQ"]
assert hx(rk_hmac_rep) == DOC["V7_HMAC_REP"]
assert hx(rk_req_cbor) == DOC["V7_REQ_CBOR"]
assert hx(rk_rep_cbor) == DOC["V7_REP_CBOR"]
assert hx(rk_req_ct) == DOC["V7_REQ_CT"]
assert hx(rk_req_tag) == DOC["V7_REQ_TAG"]
assert hx(rk_rep_ct) == DOC["V7_REP_CT"]
assert hx(rk_rep_tag) == DOC["V7_REP_TAG"]
# negative test: HMAC with a wrong epoch must NOT match the published HMAC.
assert hmac_mod.new(k_down_old, b"rk" + (2).to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16] != rk_hmac_req
print("V7 literals + negative test OK")

# ---------- Vector 8 (v0.4.6: ack_seq 0->100, flags 0x16->0x10; resend flags 0x00->0x08) ----------
# Scenario: the V7 reply frame is lost on the air; the hub still thinks epoch 0.
# ack_seq=100: the last old-epoch uplink before the switch (an ACK cannot confirm
# the lost V7 reply itself, seq=0). Flags 0x10: L0, RECEIVED only.
k_up_old, _ = session_key(0, 3, epoch=0)
# step 1: hub ACK, peer_epoch=0, old SessionKey_Down, hub_seq=101
ack8 = bytes.fromhex("000000640003000000000000")  # ack_seq=100, ack_boot=3, RECEIVED, err=0, peer_epoch=0, ch=0, len=0
assert len(ack8) == 12
h8 = hdr(0x14, 0x10, DEV_NODE, 7, 101, len(ack8))
ct8, tag8 = aead_enc(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8, ack8)
f8 = h8 + ct8 + tag8
# device decrypts with OLD down key (must succeed), NOT with new down key
assert aead_dec(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8, ct8, tag8) == ack8
try:
    aead_dec(k_down_new, DEV_NODE + (7).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8, ct8, tag8)
    raise AssertionError("new key must not decrypt V8 ACK")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
assert hx(f8) == "4A141001246F28ABCDEF000700000065000C0B24F3A8E028A5CC3A35615E4F78AF5897CAC43ECCB0C0AF12B80B93"
assert hx(f8) == DOC["V8_ACK"]  # doc extraction (P1-5)
# step 2: device re-sends the SAME reply CBOR with OLD SessionKey_Up, seq=101 (old counter space)
# flags 0x08: bit3=1 (needs ACK) -- section 8.6 item 6 requires it, else the loop never closes.
h8r = hdr(0x13, 0x08, DEV_NODE, 3, 101, len(rk_rep_cbor))
ct8r, tag8r = aead_enc(k_up_old, DEV_NODE + (3).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8r, rk_rep_cbor)
f8r = h8r + ct8r + tag8r
# step 3: hub trial-decrypts NEW epoch first (must fail), then OLD (must succeed); HMAC converges
try:
    aead_dec(k_up_new, DEV_NODE + (3).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8r, ct8r, tag8r)
    raise AssertionError("new key must not decrypt V8 resend (it is old-key)")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
assert aead_dec(k_up_old, DEV_NODE + (3).to_bytes(2, "big") + (101).to_bytes(4, "big"), h8r, ct8r, tag8r) == rk_rep_cbor
assert hmac_mod.new(k_up_new, b"rk-ok" + EPOCH_NEW.to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16] == rk_hmac_rep
assert hx(ct8r) == "9AB4C4C1C9AE0697519358E17CCFDDEE1B63451C56A4810D067140C2D7582C2B"  # flags only in AAD: ct unchanged from v0.4.5
assert hx(f8r) == "4A130801246F28ABCDEF00030000006500209AB4C4C1C9AE0697519358E17CCFDDEE1B63451C56A4810D067140C2D7582C2B7B736E3A450AF4D850E7307D61CC7B48"
assert hx(f8r) == DOC["V8_RESEND"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): payload, headers, ct/tag
assert hx(ack8) == DOC["V8_ACK_PAYLOAD"]
assert hx(h8) == DOC["V8_ACK_HDR"]
assert hx(ct8) == DOC["V8_ACK_CT"]
assert hx(tag8) == DOC["V8_ACK_TAG"]
assert hx(ct8r) == DOC["V8_RESEND_CT"]
assert hx(tag8r) == DOC["V8_RESEND_TAG"]
assert hx(rk_rep_cbor) == DOC["V8_PLAINTEXT"]  # doc extraction (v0.4.9): the duplicate plaintext line
assert hx(h8r) == DOC["V8_RESEND_HDR"]  # doc extraction (v0.4.9): standalone resend header line
print("V8 OK (Rekey loss self-healing: ACK ack_seq=100 peer_epoch=0 -> resend seq=101 flags 0x08, old key)")

# ---------- Vector 9 (v0.4.7: ack_seq 0->100, ct differs 1B, tag recomputed; v0.4.6: 64B->63B payload, 98B->97B frame, flags 0x16->0x10) ----------
# v0.4.5 had a phantom 0x00: the 12B fixed part already ends in pending_cmd_len=0,
# then 0x33 was appended again. Fixed part is 11B before pending_cmd_len.
ack9 = bytes.fromhex("0000006400030000000000") + bytes([len(rk_req_cbor)]) + rk_req_cbor  # v0.4.7: ack_seq 0->100 (was pointing at the V7 reply frame the hub never received)
assert len(ack9) == 11 + 1 + 51 == 63
h9 = hdr(0x14, 0x10, DEV_NODE, 7, 102, len(ack9))
ct9, tag9 = aead_enc(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (102).to_bytes(4, "big"), h9, ack9)
f9 = h9 + ct9 + tag9
assert len(f9) == 18 + 11 + 1 + 51 + 16 == 97
pt9 = aead_dec(k_down_old, DEV_NODE + (7).to_bytes(2, "big") + (102).to_bytes(4, "big"), h9, ct9, tag9)
assert pt9 == ack9 and pt9[11] == 51 and pt9[12:] == rk_req_cbor
assert hx(f9) == "4A141001246F28ABCDEF000700000066003FEA4EDC3A45B09A24EDF2815C2388FE9E76BB32EF47177FF199B8ED2EDB185E41C6A7D8CE2743491AE3E49F111ADED79851E48BF4BE53CE2324142A0ABEE084241F7A3A1E39FA31E270F698E30105D3"
assert hx(f9) == DOC["V9_FRAME"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): payload, header, ct/tag (ack_seq=100)
assert hx(ack9[:11]) == DOC["V9_PAYLOAD"]  # 11B fixed part before pending_cmd_len (0x33)
assert hx(h9) == DOC["V9_HDR"]
assert hx(ct9) == DOC["V9_CT"]
assert hx(tag9) == DOC["V9_TAG"]
print("V9 OK (Class B pending_cmd 0x45, 97B, cmd == V7 req CBOR)")

# ---------- Vector 10 (v0.4.6: inner hub_seq 42->43, closing the GCM leak) ----------
# Inner ACK = V2 ACK with flags.bit6=1 (0x56): the hub sets bit6 on relayed
# downlink inner frames (section 11). DeepSeek's literal "byte-identical to V2"
# conflicts with that rule; the spec wins on flags.
# v0.4.5 reused (hub_boot=7, hub_seq=42) from V2 with the same key: same key +
# same Nonce + different AAD (flags 0x16->0x56) leaks the GHASH key H.
# v0.4.6 allocates a fresh hub_seq=43 (section 11.3 iron rule); the inner ct now
# differs from V2's ct (different Nonce), which is the fix, not a bug.
h2r = hdr(0x14, 0x56, DEV_NODE, 7, 43, len(ack))
ct2r, tag2r = aead_enc(k_down, DEV_NODE + (7).to_bytes(2, "big") + (43).to_bytes(4, "big"), h2r, ack)
inner10 = h2r + ct2r + tag2r
assert inner10[2] == 0x56 and ct2r != ct2  # different Nonce -> different ct
try:  # the old V2 Nonce (seq=42) must NOT decrypt the new inner frame
    aead_dec(k_down, DEV_NODE + (7).to_bytes(2, "big") + (42).to_bytes(4, "big"), h2r, ct2r, tag2r)
    raise AssertionError("V2 Nonce must not decrypt V10 inner (hub_seq changed)")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
assert hx(inner10) == "4A145601246F28ABCDEF00070000002B000C1C9A401BD908C13787AE53054F4AF3062C738E03DCC5A788E2708A2D"
assert hx(inner10) == DOC["V10_INNER"]  # doc extraction (P1-5)
# Outer: relay SessionKey_Down, Nonce = relay_node || hub_boot || hub_seq
rinfo10 = b"AJP1" + bytes([0x01]) + HOME + HUB_NODE + RELAY_NODE + bytes([0x01]) + (7).to_bytes(2, "big") + (0).to_bytes(2, "big")
rk10 = hkdf(RELAY_KEY, SALT, rinfo10, 16)
oh10 = hdr(0x16, 0x16, RELAY_NODE, 7, 103, len(inner10))
oct10, otag10 = aead_enc(rk10, RELAY_NODE + (7).to_bytes(2, "big") + (103).to_bytes(4, "big"), oh10, inner10)
f10 = oh10 + oct10 + otag10
assert len(f10) == 18 + 46 + 16 == 80
assert aead_dec(rk10, RELAY_NODE + (7).to_bytes(2, "big") + (103).to_bytes(4, "big"), oh10, oct10, otag10) == inner10
assert aead_dec(k_down, DEV_NODE + (7).to_bytes(2, "big") + (43).to_bytes(4, "big"), h2r, ct2r, tag2r) == ack
assert hx(f10) == "4A161601246F28ABCD01000700000067002EE30D57CD2057BEDC44BEBC8352B1E9E308CCFE2203B96277D231D568C70F5670B1A3037C6EF4A6D97E5489E0920AEF4CB9E4859299B3512F492168033321"
assert hx(f10) == DOC["V10_OUTER"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): relay down key, headers, ct/tag
assert hx(rk10) == DOC["V10_KEY"]
assert hx(h2r) == DOC["V10_INNER_HDR"]
assert hx(ct2r) == DOC["V10_INNER_CT"]
assert hx(tag2r) == DOC["V10_INNER_TAG"]
assert hx(oh10) == DOC["V10_OUTER_HDR"]
assert hx(oct10) == DOC["V10_OUTER_CT"]
assert hx(otag10) == DOC["V10_OUTER_TAG"]
print("V10 OK (downlink Relay: hub_boot/hub_seq outer, inner ACK bit6=1, hub_seq=43)")

# ---------- Vector 11 (new in v0.4.6): cold-start Rekey recovery (boot 3->4) ----------
# The V7 reply was sent (boot=3, seq=0) but lost; the device then cold-starts
# (boot=4). Per section 8.6 item 3 the reply is RECOMPUTED in the current
# boot/seq space: new-epoch key derived from the current frame-header boot,
# rekey_hmac recomputed with that key; rekey_nonce and the rest of the CBOR
# are unchanged. The hub trial-decrypts by the boot in the received header.
k_up_b4, _ = session_key(0, 4, epoch=1)
assert hx(k_up_b4) == "422A328AAB6D8BFCFE5681E9906BDB9F"  # DeepSeek's independent recompute
# step 1: one business frame first (heartbeat, boot=4, seq=0) -- it occupies 0.
hb_cbor = cbor2.dumps({0: 0, 1: 26, 2: {17: 85, 18: -65, 19: 102, 16: 0}, 3: 0}, canonical=True)
assert hx(hb_cbor) == "A4000001181A02A410001118551238401318660300"
hb = hdr(0x13, 0x00, DEV_NODE, 4, 0, len(hb_cbor))
cthb, taghb = aead_enc(k_up_b4, DEV_NODE + (4).to_bytes(2, "big") + (0).to_bytes(4, "big"), hb, hb_cbor)
fhb = hb + cthb + taghb
assert aead_dec(k_up_b4, DEV_NODE + (4).to_bytes(2, "big") + (0).to_bytes(4, "big"), hb, cthb, taghb) == hb_cbor
assert hx(fhb) == "4A130001246F28ABCDEF0004000000000015AF2D8EF2C91BF89B591143CE68FD479FEA0B9350FA7436A1498ED1269FF76B7497104BD38B"
assert hx(fhb) == DOC["V11_BUS"]  # doc extraction (P1-5)
# step 2: recompute the reply HMAC with the boot=4 key (not the boot=3 key).
hmac11 = hmac_mod.new(k_up_b4, b"rk-ok" + EPOCH_NEW.to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16]
assert hx(hmac11) == "3CC37183F495041E5B3E25334D3A7748"
assert hx(hmac11) == DOC["V11_HMAC"]  # doc extraction (P1-5)
rep11 = bytes.fromhex("A4000001184502A2181A01181C50") + hmac11 + bytes.fromhex("0300")
assert len(rep11) == 32
assert rep11[:14] == rk_rep_cbor[:14] and rep11[30:] == rk_rep_cbor[30:]  # only the HMAC differs
h11 = hdr(0x13, 0x08, DEV_NODE, 4, 1, len(rep11))
ct11, tag11 = aead_enc(k_up_b4, DEV_NODE + (4).to_bytes(2, "big") + (1).to_bytes(4, "big"), h11, rep11)
f11 = h11 + ct11 + tag11
assert aead_dec(k_up_b4, DEV_NODE + (4).to_bytes(2, "big") + (1).to_bytes(4, "big"), h11, ct11, tag11) == rep11
try:  # the boot=3 key must NOT decrypt a boot=4 frame (this is the v0.4.5 bug)
    aead_dec(k_up_new, DEV_NODE + (4).to_bytes(2, "big") + (1).to_bytes(4, "big"), h11, ct11, tag11)
    raise AssertionError("boot=3 key must not decrypt V11 resend")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
assert hx(f11) == "4A130801246F28ABCDEF00040000000100203CB5CD4AA1811599E786174E94FDCED508F38C542F29E42EA05FFCB73C54DCB0B912530D158760C0401C163A9F3798F3"
assert hx(f11) == DOC["V11_RES"]  # doc extraction (P1-5)
# step 3: hub converges and ACKs with peer_epoch=1, new SessionKey_Down.
ack11 = bytes.fromhex("000000010004000000010000")  # ack_seq=1, ack_boot=4, RECEIVED, err=0, peer_epoch=1, ch=0, len=0
h11a = hdr(0x14, 0x10, DEV_NODE, 7, 104, len(ack11))
ct11a, tag11a = aead_enc(k_down_new, DEV_NODE + (7).to_bytes(2, "big") + (104).to_bytes(4, "big"), h11a, ack11)
f11a = h11a + ct11a + tag11a
assert aead_dec(k_down_new, DEV_NODE + (7).to_bytes(2, "big") + (104).to_bytes(4, "big"), h11a, ct11a, tag11a) == ack11
assert hx(f11a) == "4A141001246F28ABCDEF000700000068000C167CC855065E623236290442A7710958AFF19C3E3CB861479D7AD3B8"
assert hx(f11a) == DOC["V11_ACK"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): key, CBOR, headers, ct/tag
assert hx(k_up_b4) == DOC["V11_KEY_UP"]
assert hx(hb_cbor) == DOC["V11_CBOR"]
assert hx(hb) == DOC["V11_BUS_HDR"]
assert hx(cthb) == DOC["V11_BUS_CT"]
assert hx(taghb) == DOC["V11_BUS_TAG"]
assert hx(h11) == DOC["V11_RES_HDR"]
assert hx(rep11) == DOC["V11_RES_PLAIN"]
assert hx(ct11) == DOC["V11_RES_CT"]
assert hx(tag11) == DOC["V11_RES_TAG"]
assert hx(ack11) == DOC["V11_ACK_PAYLOAD"]
assert hx(h11a) == DOC["V11_ACK_HDR"]
assert hx(ct11a) == DOC["V11_ACK_CT"]
assert hx(tag11a) == DOC["V11_ACK_TAG"]
print("V11 OK (cold-start Rekey recovery: boot=4 key, HMAC recomputed, peer_epoch=1)")

# ---------- Vector 12 (new in v0.4.6): CRL serialization + Ed25519 signature ----------
# Pins section 13: big-endian fixed-width fields, entry values as fixed-length
# CBOR bstr (NOT uint), entry[i] itself is the deterministic CBOR map.
ca12_priv = Ed25519PrivateKey.from_private_bytes(bytes(range(0x40, 0x60)))
ca12_pub = ca12_priv.public_key().public_bytes_raw()
assert hx(ca12_pub) == DOC["V12_PUB"]  # doc extraction (P1-5)
assert hx(ca12_pub) == "2543B92FF1095511476ADC8369DB6DDC933665A11978DDA1404EE1066CA9559D"
issuer12 = hashlib.sha256(ca12_pub).digest()[:4]
assert hx(issuer12) == DOC["V12_ISSUER"]  # doc extraction (v0.4.10)
entry12_0 = bytes.fromhex("A3") + bytes([0x00]) + bytes.fromhex("44") + bytes.fromhex("00000001") + bytes([0x01]) + bytes.fromhex("48") + bytes.fromhex("0000000000000001") + bytes([0x02]) + bytes.fromhex("48") + bytes.fromhex("00000000000000FF")
entry12_1 = bytes.fromhex("A1") + bytes([0x03]) + bytes.fromhex("50") + bytes.fromhex("00112233445566778899AABBCCDDEEFF")
assert len(entry12_0) == 27 and len(entry12_1) == 19
crl12_body = (1).to_bytes(4, "big") + issuer12 + (2).to_bytes(2, "big") + entry12_0 + entry12_1
assert len(crl12_body) == 56
assert hx(crl12_body) == DOC["V12_BODY"]  # doc extraction (P1-5)
assert hx(crl12_body[:4]) == DOC["V12_VERSION"]  # doc extraction (v0.4.10): crl_version decomposition line
assert hx(crl12_body[4:8]) == DOC["V12_ISSUER"]  # doc extraction (v0.4.10): issuer_key_id decomposition line
assert hx(crl12_body) == "00000001033962190002A300440000000101480000000000000001024800000000000000FFA1035000112233445566778899AABBCCDDEEFF"
sig12 = ca12_priv.sign(crl12_body)
assert hx(sig12) == DOC["V12_SIG"]  # doc extraction (P1-5)
# doc extraction (v0.4.7): entries
assert hx(entry12_0) == DOC["V12_E0"]
assert hx(entry12_1) == DOC["V12_E1"]
assert hx(sig12) == "B2A295373BD26D0516BB36CB6ACB2D2BF2EF7C0BA67346D39DFE94D21E8473B0C3C0F26F9AEAE329389C28AFB7C539325424B2180967665558539C727B1EAB0F"
ca12_priv.public_key().verify(sig12, crl12_body)
# negative test: flipping any byte of crl_body must fail verification.
bad12 = bytearray(crl12_body); bad12[10] ^= 0x01
try:
    ca12_priv.public_key().verify(sig12, bytes(bad12))
    raise AssertionError("tampered crl_body must not verify")
except Exception as e:
    assert "InvalidSignature" in type(e).__name__ or "signature" in str(e).lower()
print("V12 OK (CRL body 56B, Ed25519 signature verifies, tamper fails)")

# ---------- V13: post-wrap first frame with WRAP bit (epoch=1) ----------
# Epoch 1 opened by preventive Rekey at boot 0xFF00; the epoch's first
# authenticated frame is the Rekey REPLY (0x45) at boot=0xFF05 (guard
# 0xFF05 > 0x00FF, seq=0, flags 0x00) -- a fall Data with seq=0 cannot be the
# epoch's first frame (it would follow the reply at seq>=1). 256+ cold
# starts later, the first successful uplink after wraparound is boot=0x0100
# with WRAP=1 (a fall Data, flags 0x2E).
k13_pre, _ = session_key(0, 0xFF05, epoch=1)
k13_post, _ = session_key(0, 0x0100, epoch=1)
assert hx(k13_pre) == DOC["V13_PRE_KEY"]  # doc extraction (v0.4.11)
assert hx(k13_post) == DOC["V13_POST_KEY"]  # doc extraction (v0.4.11)
# pre-wrap frame: Rekey reply (same construction as V7, reusing its nonce).
# reply HMAC: HMAC-SHA256(new Key_Up, "rk-ok" || epoch_new || nonce)[:16]
rk_hmac_rep13 = hmac_mod.new(k13_pre, b"rk-ok" + (1).to_bytes(2, "big") + RK_NONCE, hashlib.sha256).digest()[:16]
assert hx(rk_hmac_rep13) == DOC["V13_PRE_HMAC"]  # doc extraction (v0.4.12)
# reply CBOR: {0:0, 1:0x45, 2:{26:epoch_new, 28:hmac}, 3:0} (32B)
rk_rep_cbor13 = cbor2.dumps({0: 0, 1: 0x45, 2: {26: 1, 28: rk_hmac_rep13}, 3: 0}, canonical=True)
assert len(rk_rep_cbor13) == 32
assert hx(rk_rep_cbor13) == DOC["V13_PRE_CBOR"]  # doc extraction (v0.4.12)
h13_pre = hdr(0x13, 0x00, DEV_NODE, 0xFF05, 0, len(rk_rep_cbor13))
nonce13_pre = DEV_NODE + (0xFF05).to_bytes(2, "big") + (0).to_bytes(4, "big")
ct13_pre, tag13_pre = aead_enc(k13_pre, nonce13_pre, h13_pre, rk_rep_cbor13)
assert hx(h13_pre + ct13_pre + tag13_pre) == DOC["V13_PRE_FRAME"]  # doc extraction (v0.4.12)
# the reply decrypts with the new epoch-1 key; the old epoch-0 key must not
assert aead_dec(k13_pre, nonce13_pre, h13_pre, ct13_pre, tag13_pre) == rk_rep_cbor13
try:
    aead_dec(session_key(0, 0xFF05, epoch=0)[0], nonce13_pre, h13_pre, ct13_pre, tag13_pre)
    raise AssertionError("old epoch key must not decrypt the V13 reply")
except Exception as e:
    assert "InvalidTag" in type(e).__name__ or "tag" in str(e).lower()
h13_post = hdr(0x13, 0x2E, DEV_NODE, 0x0100, 0, len(cbor_fall))
nonce13_post = DEV_NODE + (0x0100).to_bytes(2, "big") + (0).to_bytes(4, "big")
ct13_post, tag13_post = aead_enc(k13_post, nonce13_post, h13_post, cbor_fall)
assert hx(h13_post + ct13_post + tag13_post) == DOC["V13_POST_FRAME"]  # doc extraction (v0.4.11)
# WRAP bit is inside the 18B header (AAD): same frame with WRAP=0 must tag differently.
_, tag13_nowrap = aead_enc(k13_post, nonce13_post, hdr(0x13, 0x0E, DEV_NODE, 0x0100, 0, len(cbor_fall)), cbor_fall)
assert tag13_nowrap != tag13_post
print("V13 OK (pre-wrap Rekey reply boot=0xFF05 WRAP=0; post-wrap frame boot=0x0100 WRAP=1; WRAP bound to tag)")

# ---------- CBOR examples: all 29 events + Discover ----------
def ex(obj):
    return cbor2.dumps(obj, canonical=True).hex().upper()


EVENTS = [
    ("presence", 0, 0, {0: 1, 1: 85}),
    ("absence", 1, 0, {0: 1, 2: 600}),
    ("fall_suspected", 2, 2, {0: 0, 1: 68, 2: 12}),
    ("fall_confirmed", 3, 3, {0: 0, 1: 92}),
    ("still", 4, 1, {0: 0, 2: 300}),
    ("on", 5, 0, {0: 1, 10: 1}),
    ("off", 6, 0, {0: 1, 10: 0}),
    ("door", 7, 0, {0: 2, 10: 1}),
    ("temp", 8, 0, {0: 1, 5: 253}),
    ("humidity", 9, 0, {0: 1, 6: 60}),
    ("smoke", 10, 3, {0: 3, 7: 42, 8: True, 9: False}),
    ("gas", 11, 3, {0: 3, 7: 1200, 8: True, 9: False}),
    ("water", 12, 2, {0: 2}),
    ("motion", 13, 0, {0: 1, 1: 71}),
    ("taken", 14, 0, {3: 2}),
    ("missed", 15, 1, {3: 2, 13: 1765000000, 14: 480}),
    ("low", 16, 1, {3: 2, 17: 12}),
    ("opened", 17, 0, {3: 2}),
    ("sos", 18, 3, {0: 0}),
    ("cancel", 19, 0, {24: bytes.fromhex("246F28ABCDEF0000000300000080"), 25: 1}),
    ("confirm", 20, 0, {3: 2}),
    ("reminder_ack", 21, 0, {3: 2}),
    ("battery_low", 22, 1, {17: 15}),
    ("tamper", 23, 2, {0: 1}),
    ("online", 24, 0, None),
    ("offline", 25, 1, None),
    ("heartbeat", 26, 0, {17: 85, 18: -65, 19: 102, 16: 0}),
    ("command_result", 27, 0, {20: bytes.fromhex("00070000002A"), 21: 0, 22: 0, 23: 1}),
    ("remind", 28, 1, {3: 2, 4: 2}),
    ("brightness", 29, 0, {0: 1, 11: 80}),
]
print()
print("== CBOR examples (all 29 events, type=0 radar unless noted) ==")
for name, ev, level, data in EVENTS:
    obj = {0: 0, 1: ev, 3: level}
    if data is not None:
        obj[2] = data
    print(f"{name:15s} ev={ev:2d}  {ex(obj)}  ({len(cbor2.dumps(obj, canonical=True))}B)")
disc = {0: 0, 1: "RD-01", 2: 102, 3: {0: True, 1: True, 2: False, 3: True, 4: 1}}
print("Discover radar:", ex(disc), f"({len(cbor2.dumps(disc, canonical=True))}B)")
print("\nALL V1-V13 LITERAL ASSERTIONS PASSED (spec bytes are pinned; flip any published byte and this run fails)")
print(f"DOC EXTRACTION OK: {len(DOC)} published values match the .md text (edit the doc and this run fails)")
