AJP1-LC/1 | MSG:REVIEW-REQ | DOC:W=v0.4.7 M=v0.3.8 | TS:2026-12-06
FMT: https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/llm-compact-v1.md
DOC: W=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/wire/ajp1-wire-v0.4.7.md
DOC: M=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/protocol/ajp1-main-v0.3.8.md
DOC: T=https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/verify_vectors.py
SCOPE: DELTA v0.4.7 (only the items below; do not re-review unchanged text)
CTX:
+ W§4.1 last_boot scope: last_boot is scoped (node_id, key_epoch), NOT a single device-wide value; when key_epoch changes, the baseline is cleared and rebuilt by the first AEAD-authenticated frame of the new epoch (old-epoch frames always rejected); the phrase "同一 key_epoch 内" is kept as the operational rule itself (deleting it would make the cross-epoch check wrong); M§7.6 REPAIRING row cites this rule
+ W§15.8 failure-scenario table rewritten to the 4-tuple (epoch_new, rekey_nonce, reply_seq, boot_at_reply); "byte-identical" applies only to same-boot resend; cold-start (boot changed) recomputes rekey_hmac in the current boot/seq space (V11); power-loss row points to V11; W§16 key_epoch row updated to the 4-tuple
+ W§4.3 non-event replay gap closed: v0.4.6 wrongly said the 60s un-persisted interval is covered by event-layer message_id dedup -- ACK/Probe/Relay-outer frames never enter event dedup; sensitive control frames (Rekey request 0x45, ACK carrying pending_cmd) must atomically persist highest+64-bit bitmap to NVS BEFORE acting (persist-then-act); hub (DB gateway) same rule; pure-receipt ACKs and Probes do not trigger immediate persist (replay changes no state; residual 60s window accepted)
+ W§8.6 item 6 synced to cold-start HMAC recompute (was "resend the same CBOR once", contradicting item 3 / V11 3E47F521->3CC37183); W§15.8 two rows synced to the 4-tuple
+ W§8.6 item 3 atomic update + second power-loss: persist the 4-tuple atomically before sending the reply; on second power loss recover from the committed 4-tuple; an allocated reply_seq is never reused; same-boot retry reuses (reply_seq, boot_at_reply), never allocates a new seq
+ W§11.2 relay persistence synced to 8B bitmap: highest + 64-bit bitmap (8B) in one atomic persist
+ W§3.3 boot wraparound: Rekey OR re-pair (was re-pair only, contradicting §4.1/§4.2)
+ W§4.2 safe-fault predicate fixed: only after >=1 authenticated Rekey request past the freeze line AND 24h from the first without convergence; pure silence does not count (hub powered off / offline 24h must not pin the device into a fault needing a site visit)
+ W§4.2 freeze line vs §8.6 item 6: item 6 old-space resend stops at the freeze line too; only new-space reply frames remain (device re-sends the reply with the new SessionKey_Up in the new epoch space)
+ W§12 single dictionary residue + §8.6 pseudocode: correlation_id->correlation (2 places); "28: hmac"->"28: rekey_hmac" (pseudocode + §15.7/§15.8, 4 places)
+ W§11.2 truncated-hash collision policy (v0.4.7): cache key Truncate8(SHA256(message_id)) 8B + 4B timestamp = 12B/entry; hash equality != message identity -- a collision drops the later legitimate event as a duplicate; expected collisions ~2.4e-13 in a 3000-entry table (birthday bound 3000^2/2 / 2^64), accepted as residual risk; full message_id is NOT stored (that would revert to the 30B/entry scheme)
+ V9 recomputed: ack_seq 0->100 (aligns with V8; an ACK cannot confirm the lost V7 reply seq=0), ack_boot=3, peer_epoch=0; ct differs 1 byte (ct[3] 0x5E->0x3A, XOR with 0x64); tag recomputed 241F7A3A...; payload 63B, frame 97B
+ W§4.3 L3 "permanent" limited: permanent dedup only inside the 100000-entry live window (archive is audit-only, never queried)
+ M§8.1 event example "fall"->"fall_confirmed" (fall is not in the frozen enum; W§8.2 events 2/3 are fall_suspected/fall_confirmed)
+ "## 8. 事件与命令" chapter title added (was missing between §7.4 and §8.1)
+ Version leftovers cleared: W§16 text v0.3.8, "10 组"->"12 组" + cold-start Rekey recovery + CRL serialization, table header v0.4.7 (v0.4.2-v0.4.6 cumulative); W§15.11 comment relay_boot=7->hub_boot=7; M header v0.3.8; M§13 reference v0.4.7; M§20 list re-sorted ascending (v0.3.8 last); README 203B/169B annotated as corrected to 204B/170B in v0.4.6
+ T: script v8 extracts 114 published values from the .md (was 25: V2 payload, V4 all 19 intermediates, V5 key/header, V6 all 24 incl V6_WRONG/V6_S8 cross-check, V7 11, V8 6, V9 4, V10 7, V11 13, V12 2); run it: pip install cbor2 cryptography; python3 tools/verify_vectors.py (exit 0 = V1-V12 byte-for-byte); tamper both ways tested exit 1 (4 doc values + 1 script literal, restored after)
ASK: VOTE FREEZE? Y/N | P0[] P1[] | VEC V1..V12 OK/FAIL
FLAG: V9 ct differs from v0.4.6 in exactly 1 byte (ct[3] 0x5E->0x3A). Confirm this is the ack_seq 0->100 XOR difference, not a recompute error.
FLAG: W§4.1 keeps "同一 key_epoch 内". Confirm deleting it would break the cross-epoch check.
RULE: reply in AJP1-LC/1; claim->locator; hex UPPER no spaces; lengths in B
