AJP1-LC/1 | MSG:REVIEW-REQ | DOC:W=v0.4.6 M=v0.3.7 | TS:2026-12-06
FMT: https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/llm-compact-v1.md
DOC: W=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/wire/ajp1-wire-v0.4.6.md
DOC: M=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/protocol/ajp1-main-v0.3.7.md
DOC: T=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/verify_vectors.py
SCOPE: DELTA v0.4.6 (only the items below; do not re-review unchanged text)
CTX:
+ W§8.6 cold-start Rekey executable: persist (epoch_new,rekey_nonce,reply_seq,boot_at_reply) 4-tuple atomically with key_epoch; same-boot resend recompute => byte-identical outer frame; cold start (boot changed) recompute in current boot/seq space (new-epoch key per current header boot, rekey_hmac recomputed); hub trial-decrypts by received header boot; cross-boot byte-identity NOT required
+ W§8.6+§4.2 24h trigger split: soft trigger seq>=0xFF000000 or boot>=0xFF00 => hub must Rekey within 24h; hard freeze line seq>=0xFFFFFF00 => device stops all old-epoch encrypted frames (Probe incl; Rekey reply on new space unaffected); safe-fault only after 24h continuous Rekey failure past freeze line
+ W§4.1 unauthenticated boot-rollback DoS closed: device enters REPAIRING only if notice ack_boot == local current boot (else discard as stale); hub verifies rejected frame AEAD Tag with SessionKey_Up(observed_boot,current_epoch) before notifying (max 1 trial-decrypt/10s/device; fail => silent drop, no notice, no event 32); hub must not take device off ONLINE or reject later boot>=last_boot frames on unauthenticated header; notice per rejected frame allowed, rate-limited 1/5min
+ W§9 定向通知 defined: one ACK(4) frame, delivery_status=REJECTED, error_code=0x08; not counted in rejected-frame delivery accounting; does not trigger retransmission
+ W§9 V9 ghost byte + double count: ACK fixed part 11B before pending_cmd_len (12B incl it); pending_cmd direct 204B / relayed 170B (v0.4.5 203/169 double-counted 1B); V9 payload 64B->63B, frame 98B->97B
+ M§8.5/§8.6/§11.4/§8.1 single dictionary finish: hum->humidity; light cmd col 0x40 light_set {state,bri} (brightness is event 29, not a command); sos cmd confirm->sos_confirm; M§8.6 correlation_id->correlation; cancel/smoke/gas required fields; M§11.4 top Topic list adds elder/{home_id}/hub/event (event 31); M§8.1 msg_id example 60 hex chars
+ W§13 CRL serialization frozen: fixed-width fields big-endian; entry values uniform fixed-length CBOR bstr (model_id bstr(4B), serial_from/to bstr(8B), pubkey_sha256_16B bstr(16B)); entry[i] itself is the deterministic CBOR map (0xA3/0xA1 is the map header, never written twice); verify against received crl_body raw bytes, no re-serialization after parse
+ W§11.2 dedup cache budget: 12B/entry + index, 3000 entries >=50KB budget (S3 hub; open addressing 0.7 load ~4286 slots x 12B); v0.4.4 34B/100KB was the old full-message_id scheme, void; C3 Class A relay smaller burst table (>=256 entries ~3KB) + rate limit, 300s final dedup by hub event layer
+ W§11.3 iron rule: hub switching bit6 on retransmit of a downlink frame must allocate a new hub_seq; never re-encrypt same (hub_boot,hub_seq) with bit6 flipped (same key+Nonce, changed AAD leaks GCM GHASH key H)
+ W§4.3 restart window lower bound highest_nvs-63 (64-bit bitmap aligned; v0.4.5 highest-600 pointed the wrong way: the un-persisted 600 sit ABOVE highest_nvs); 60s un-persisted interval is (highest_nvs,highest_ram], replay covered by event-layer message_id dedup; bitmap persisted atomically with highest (8B)
+ W§4.3 L3 dedup cap 100000 entries (L3 event_uid records ONLY, NOT the pairing table; pairing table is 8-15 devices/home, unaffected) + JSONL archive export before freeing space; refuse new pairing only when DB full AND archive unwritable
+ W§4.3 same-boot seq regression NOT covered (user decision): indistinguishable from replay, no automatic recovery path; manual re-pair only
+ V8 recomputed: ACK ack_seq 0->100 (last old-epoch uplink before switch; an ACK cannot confirm the lost V7 reply seq=0), flags 0x16->0x10 (L0, RECEIVED); resend flags 0x00->0x08 (§8.6 item 6 bit3=1); resend ct unchanged (flags only in AAD), tag recomputed
+ V9 recomputed: payload 63B, len=0x3F, frame 97B, flags 0x10
+ V10 recomputed: inner ACK hub_seq 42->43 (v0.4.5 reused V2's (hub_boot=7,hub_seq=42) same key+Nonce, AAD-only change); inner ct now differs from V2 (different Nonce) -- this IS the fix
+ V11 NEW cold-start Rekey recovery (boot 3->4): business heartbeat frame first (boot=4,seq=0), resend reply (boot=4,seq=1, HMAC recomputed 3E47F521->3CC37183 with boot=4 key), hub ACK peer_epoch=1 hub_seq=104; boot=3 key decrypt => InvalidTag
+ V12 NEW CRL vector: crl_body 56B (version 1, issuer 03396219, count 2, segment + single entries), Ed25519 signature verifies, 1-byte tamper fails
+ T: script v7 extracts 25 published values from the .md (V1/V3/V11/V12 added); run it: pip install cbor2 cryptography; python3 tools/verify_vectors.py (exit 0 = V1-V12 byte-for-byte; tamper both ways tested exit 1)
ASK: VOTE FREEZE? Y/N | P0[] P1[] | VEC V1..V12 OK/FAIL
FLAG: V10 inner ct no longer matches V2 ct (Nonce changed by hub_seq 43). Confirm this is required by the GCM fix, not a regression.
FLAG: V9 payload 63B (11B fixed + 0x33 + 51B). Confirm the 12B fixed part already ends in pending_cmd_len=0, so the v0.4.5 64B had one phantom 0x00.
RULE: reply in AJP1-LC/1; claim->locator; hex UPPER no spaces; lengths in B
