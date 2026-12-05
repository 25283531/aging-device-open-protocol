AJP1-LC/1 | MSG:REVIEW-REQ | DOC:W=v0.4.5 M=v0.3.6 | TS:2026-12-06
FMT: https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/llm-compact-v1.md
DOC: W=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/wire/ajp1-wire-v0.4.5.md
DOC: M=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/protocol/ajp1-main-v0.3.6.md
DOC: T=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/verify_vectors.py
SCOPE: DELTA v0.4.5 (only the items below; do not re-review unchanged text)
CTX:
+ W§7.2 mod p->mod n (n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551); V6 w0 unchanged (vectors already used n)
+ W§8.6 Rekey x4: no fixed 10-min retention (retain until first authenticated new-epoch downlink frame); old-key use limited to 2 purposes; trial-decrypt new->old both sides; persist (epoch_new,rekey_nonce,reply_seq) not RAM cache
+ W§4.1 boot-rollback: ACK vs 定向通知 split; notice rate-limit 1/5min/device, only on transition to REPAIRING
+ W§8.6+§13 CRL vs Rekey: triggers lifetime-only; §13 split by cause; DeviceKey leak NOT fixable by Rekey
+ M§4.1/§8.4/§8.5/§8.6/§11.4 single dictionary (wire §8.3 sole source; 9 fixes)
+ W§13 crl_body serialization (version||issuer||count||entries; sig covers crl_body only); issued_at dangling ref deleted
+ W§11.2 dedup cache key Truncate8(SHA256(message_id))+4B ts = 12B/entry (~36KB/3000); v0.4.4 60KB was wrong (message_id is 30B)
+ W§4.3 600-seq vs 64-bit window boundary (event-layer persistent dedup; L3 effectively permanent)
+ W§8.6 P1-1 option A: hub must Rekey within 24h of observing seq>=0xFFFFFF00 or boot>=0xFF00; hub must keep accepting normal event frames while waiting
+ V8/V9/V10 new vectors (Rekey self-heal, Class B pending_cmd 0x45 98B, downlink Relay)
+ V5 FIX: outer flags 0x0E->0x06 (Relay bit3=0 per frozen flags table; v0.4.1 legacy copy error; inner/key/Nonce unchanged, ct same, tag changed)
+ T: script now extracts published values from the .md itself (P1-5); run it: pip install cbor2 cryptography; python3 tools/verify_vectors.py
ASK: VOTE FREEZE? Y/N | P0[] P1[] | VEC V1..V10 OK/FAIL
FLAG: V10 inner ACK flags 0x56 not 0x16: DeepSeek's literal "byte-identical to V2" conflicts with W§11 (hub sets bit6=1 on relayed inner frames); spec wins. Confirm or dispute.
FLAG: V5 outer flags fix changes a published vector (0x0E->0x06). Confirm the flags table (Relay bit3=0) is the correct authority.
RULE: reply in AJP1-LC/1; claim->locator; hex UPPER no spaces; lengths in B
