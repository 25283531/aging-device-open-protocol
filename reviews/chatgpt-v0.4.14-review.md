AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.14 M=v0.3.15 | TS:2026-12-09

RUN-BLOCK: 已先尝试获取并执行两个脚本，但运行环境无法解析 `raw.githubusercontent.com`：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
```

因此 `verify_vectors.py` 与 `flip_test.py` 均未执行，不能记为通过。我会继续核对本轮唯一声明的 §4.1 改动及其上下文；运行状态保持 NOT RUN。

AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.14 M=v0.3.15 | TS:2026-12-09

VERDICT: HOLD

P0-1: [W§4.1 L154；W§3.3；W§8.6 第 2、4、6 条] **“起始&#x20;**`> 0x00FF`**&#x20;即代表回绕后世代是新的、无 Nonce 复用”不成立。** 当前 guard 没有排除“配对记录回滚到较早 epoch，音箱仍停留在该旧 epoch”的情况。

反例：

- 旧 epoch 起始 `boot=0x0100`，同一 epoch 已使用过 `boot=0x0200`，并运行到 `last_boot=0xFF20`。
- Rekey 回复丢失，音箱仍处于旧 epoch；随后设备配对记录回滚到旧 epoch，但独立的 32 位 `boot_counter` 未回滚。
- 设备回绕后再次发送 `boot=0x0200`、`WRAP=1`。音箱仍认为旧 epoch 是当前活动 epoch。
- 当前 guard 的条件均可满足：首帧起始 `> 0x00FF`、`observed_boot > 0x00FF`、`WRAP=1`、`last_boot ≥ 0xFF00`。
- 但同一 epoch、同一低 16 位 `boot`、同一 `seq` 可能再次使用相同 GCM Nonce。`SessionKey` 由低 16 位 `boot` 派生，故这不是单纯的重放窗口问题。

**建议修订方向：** 不要仅用 `epoch` 首帧 `boot > 0x00FF` 推导“无 Nonce 复用”。至少需要把合法回绕 epoch 的起始边界与 `0xFF00` 预防性 Rekey 规则绑定，并限制回绕后可接受的 `observed_boot` 范围（例如必须仍低于 `0xFF00`）；还需明确配对记录回滚后，如何证明该 epoch 至多经历一次回绕。不能把 §3.3 的正常运行约束直接当成配对记录回滚后的充分证明。

FLAG-1: [W§4.1 L154；W§8.6 第 4 条] **两种音箱状态的拆分方向正确，但第二种状态的安全结论过强。**

- 音箱已确认新 epoch：旧 epoch 帧不属于当前活动 epoch，不进入 WRAP 路径。此条件成立。
- 音箱仍在旧 epoch、Rekey 回复丢失：按当前活动 epoch 判断是合理的；但“起始 `> 0x00FF` 即无 Nonce 复用”仍有上述反例，不能 PASS。

FLAG-2: [W§15.1–§15.14] 向量章节与 v0.4.13 **逐字节一致**。本轮没有发现向量正文变化。

FLAG-3: [M v0.3.15 文件头] 主协议 live 引用已更新至 v0.4.14；残留 v0.4.13 出现在历史修订/评审背景中，不视为当前引用滞后。

FLAG-4: [T:verify_vectors.py；F:flip_test.py] 用户声明“无工具改动”，但文件 SHA 与上轮 v0.4.13 评审记录不同：

- T：旧 `75f3d2c7c63409db4cc0e480b931362e5f375319` → 新 `61e2f2c7ac0beae62d201c7796c10961c554ce3d`
- F：旧 `97652f7d8ce04a0a64a06c429e5dc0878f041c01` → 新 `b21bbaf5742b1c075e682eb6ce7c616c8c663996`

当前脚本说明文字已出现 v0.4.14 版本标注。文件级别并非完全未变；本轮无法据此证明执行逻辑是否也有变化。

RUN-BLOCK: 两个脚本均未实际执行。下载阶段的实际错误：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
```

没有 `verify_vectors.py` 或 `flip_test.py` 的实际运行输出，不能记为通过。

VEC: V1..V13 NOT RUN\
FLIP: NOT RUN

FILES: W SHA=946f954ffdc8e50e93082ff7560a5db81961af4c；M SHA=27401647ff1c1a90d98075b05aef454be75ac071；T SHA=61e2f2c7ac0beae62d201c7796c10961c554ce3d；F SHA=b21bbaf5742b1c075e682eb6ce7c616c8c663996；REQ SHA=858f559ef2198be0e6fc112b25148ef398e4ed35；FMT SHA=a10608273e1f61f868c438356315b896cb77a60d。

VOTE: N | P0[1] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: 本轮唯一规范改动确实针对了 v0.4.13 的旧 epoch 排除条件过于绝对的问题，但新拆分没有充分证明第二种状态下的 Nonce 唯一性。建议先修正 WRAP guard 的资格边界，再进行下一轮复核；脚本执行仍须在可访问仓库的环境完成。
