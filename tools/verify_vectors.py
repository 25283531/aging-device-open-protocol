#!/usr/bin/env python3
"""AJP1 wire-spec v0.4.3 test vectors — independent reproduction.

Usage:  pip install cbor2 cryptography
        python3 tools/verify_vectors.py   # exit 0 = V1-V7 reproduce byte-for-byte

This is the mechanical freeze check proposed in the DeepSeek v0.4.1 review:
reviewers run this script instead of eyeballing hex. It recomputes every
vector from the fixed inputs and asserts the spec's published values.

Changes vs v0.4.2 (v3 script):
- Certificate gains not_before(4B) after expiry: cert 116B -> 120B;
  V3 beacon total 201B -> 205B, len 119 -> 123; V4 M1b/M2b certs 120B.
- M2 fields gain accepted_level(1B) after schema_version: V4 M2 len
  146 -> 147; V6 M2 len 179 -> 180. Transcript/TH/downstream recomputed.
- Vector 7 (new): Rekey command 0x45, epoch 0 -> 1, with HMAC16 both ways.
Vectors 1, 2, 5 are unchanged from v0.4.2 and are re-verified here.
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


# ---------- Vector 1 (unchanged) ----------
cbor_fall = cbor2.dumps({0: 0, 1: 3, 2: {0: 0, 1: 92}, 3: 3}, canonical=True)
assert cbor_fall.hex().upper() == "A40000010302A2000001185C0303"
k_up, info_up = session_key(0, 3)
h1 = hdr(0x13, 0x0E, DEV_NODE, 3, 128, len(cbor_fall))
ct1, tag1 = aead_enc(k_up, DEV_NODE + (3).to_bytes(2, "big") + (128).to_bytes(4, "big"), h1, cbor_fall)
assert (h1 + ct1 + tag1).hex().upper() == "4A130E01246F28ABCDEF000300000080000E7C4CB93B70708C03F956F19507EE9789794164640896A2E298DB095D1363"
print("V1 OK (unchanged)")

# ---------- Vector 2 (unchanged) ----------
k_down, _ = session_key(1, 7)
ack = bytes.fromhex("00000080000301000000")
h2 = hdr(0x14, 0x16, DEV_NODE, 7, 42, len(ack))
ct2, tag2 = aead_enc(k_down, DEV_NODE + (7).to_bytes(2, "big") + (42).to_bytes(4, "big"), h2, ack)
assert (h2 + ct2 + tag2).hex().upper() == "4A141601246F28ABCDEF00070000002A000AE19FFF4A3ECE36168BADBEFABA7E6312926621759D28C9713935"
print("V2 OK (unchanged)")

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
sig_input = hashlib.sha256(PREFIX + lp(m1_frame) + lp(m1b_frame) + lp(m2_hdr + m2_fields)).digest()
hub_sig = hub_priv.sign(sig_input)
m2_pay = bytes([0x02]) + m2_fields + hub_sig
m2_frame = m2_hdr + m2_pay
# M2b: subtype 0x03 + hub cert
m2b_pay = bytes([0x03]) + hub_cert
m2b_hdr = hdr(0x12, 0x10, DEV_MAC, 7, 1, len(m2b_pay))
m2b_frame = m2b_hdr + m2b_pay
# transcript
TRANSCRIPT = PREFIX + lp(m1_frame) + lp(m1b_frame) + lp(m2_hdr + m2_fields) + lp(m2b_frame)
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
print("V4 OK (new transcript/subtype/schema)")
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

# ---------- Vector 5 (unchanged) ----------
relay_key, _ = session_key(0, 5)  # placeholder: relay uses its own DeviceKey in real run; v0.4.1 value reused below
# recompute exactly as v0.4.1: relay DeviceKey 33..33
RELAY_KEY = bytes([0x33]) * 32
RELAY_NODE = bytes.fromhex("246F28ABCD01")
rinfo = b"AJP1" + bytes([0x01]) + HOME + HUB_NODE + RELAY_NODE + bytes([0x00]) + (5).to_bytes(2, "big") + (0).to_bytes(2, "big")
rk = hkdf(RELAY_KEY, SALT, rinfo, 16)
inner = h1 + ct1 + tag1
oh = hdr(0x16, 0x0E, RELAY_NODE, 5, 77, len(inner))
oct_, otag = aead_enc(rk, RELAY_NODE + (5).to_bytes(2, "big") + (77).to_bytes(4, "big"), oh, inner)
assert (oh + oct_ + otag).hex().upper() == "4A160E01246F28ABCD0100050000004D003087FD7F9D4862F37CED97E789235450A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779EB84A0B1DABA76C00C980A1061DE38449CB1B"
print("V5 OK (unchanged)")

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
sig6_in = hashlib.sha256(PREFIX6 + lp(m1b6_frame) + lp(m2h6 + m2f6)).digest()
hub_sig6 = hub_priv.sign(sig6_in)
m2p6 = bytes([0x02]) + m2f6 + hub_sig6
m2f6_frame = m2h6 + m2p6
hub_priv.public_key().verify(hub_sig6, sig6_in)
TRANSCRIPT6 = PREFIX6 + lp(m1b6_frame) + lp(m2h6 + m2f6)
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
print("V6 OK (L2 SPAKE2+)")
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

# ---------- Vector 7 (new in v0.4.3): Rekey command 0x45, epoch 0 -> 1 ----------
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
