AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.15 M=v0.3.16 | TS:2026-12-09

VERDICT: HOLD

P0-1: [W§4.1 L154；W§8.6] **每 epoch 的&#x20;**`wrapped`**&#x20;标志仍存在第二次回绕的漏检窗口。**

反例：

1. epoch 首帧 `boot=0xFF05`，符合新守卫。
2. 第一次回绕后，音箱接受 `boot=0x0100`，原子设置 `wrapped=1`，`last_boot=0x0100`。
3. 随后接受 `boot=0x0200, seq=0`，`last_boot` 更新为 `0x0200`。
4. 设备在同一 epoch 内再次经历 65536 次冷启动，第二次回绕后又发出 `boot=0x0200, seq=0`。

此时：

- `observed_boot < last_boot` 为假（两者相等）。
- 规范规定的第二次回绕检测条件不触发。
- 发送方已经再次使用同一 `(peer_id, boot, seq)`，同一 epoch 下派生出相同 SessionKey 和 GCM Nonce。即使接收端随后因重放窗口拒绝该帧，Nonce 重用已经发生。

因此，`observed_boot < last_boot AND WRAP=1` 不能覆盖相等值这一情形。更根本的问题是：仅凭 16 位 `boot` 和一个持续为 1 的 WRAP 位，音箱无法区分同一 boot 世代内的正常同 boot 多帧与第二次回绕后的重复 boot。

**FIX:** 必须确保第二次回绕在发送端发生前被禁止，而不能只依赖音箱观测到 `boot` 倒退后的补救。应明确规定设备依据持久化的完整 32 位计数器及 epoch 起始计数，检测到本 epoch 已发生一次回绕后，第二次 16 位回绕前必须成功完成 Rekey；未完成时进入安全故障状态，禁止继续发送加密帧。音箱侧 `wrapped` 仍作为纵深防御保留，但不能宣称当前比较条件覆盖所有第二次回绕。

FLAG-1: [W§4.1 L154；review-request CTX P0 FIX] **首次回绕的两个边界修复有效。**

- 原反例 epoch 起始 `boot=0x0100`，现在不满足首帧 `boot ≥ 0xFF00`，不具备回绕资格。
- 合法 epoch 的回绕前 boot 范围为 `[0xFF00, 0xFFFF]`，回绕后接受范围为 `[0x0000, 0xFEFF]`，两段不重叠。
- 因此，v0.4.14 的首次回绕 Nonce 重用反例已被关闭。

FLAG-2: [W§4.1 L154] **配对记录回滚深度拆分正确。**

- 回滚正好落回音箱当前活动 epoch：按该 epoch 的 guard 判定。
- 回滚落到更旧 epoch：不属于当前活动 epoch，不进入 WRAP 重建路径。\
  两种情况没有被合并成同一结果。

FLAG-3: [W§4.1 L154] `wrapped`**&#x20;原子持久化设计方向正确，但检测条件不完备。** 对于 `observed_boot < last_boot` 的第二次回绕，标志能阻止再次重建；但不能覆盖上述 `observed_boot == last_boot` 的重复 Nonce 情形。

FLAG-4: [W§15.1、§15.3、§15.5、§15.7、§15.14] 五个指定向量小节与 v0.4.14 **逐字节一致**。本轮未发现向量正文变化。此项仅为文档比较，不代表脚本验证通过。

FLAG-5: [T:verify_vectors.py；F:flip_test.py] 新文件 SHA：

- T：`c879a9ba318745d0ac7d3abfee8c102eea5000fb`
- F：`61d9ab41ff144b9c8d1e115a2ba8cf5315511569`

两份脚本文件 SHA 均有变化。新版本说明称仅改 docstring；本轮未能取得旧脚本内容作完整差异核验。

RUN-BLOCK: **两个脚本均未实际运行。** 已按要求先尝试下载并执行，下载失败：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
```

因此没有以下命令的实际输出行：

```
python3 tools/verify_vectors.py
python3 tools/flip_test.py
```

不能将向量标记为 OK，也不能将翻转测试标记为 PASS。

VEC: V1..V13 NOT RUN\
FLIP: NOT RUN

FILES: W SHA=9de8b2f91e8d9072f1a1d2b946602afda4184e98；M SHA=0984eb75f0234c2d03de60287240b0c2e628dadb；T SHA=c879a9ba318745d0ac7d3abfee8c102eea5000fb；F SHA=61d9ab41ff144b9c8d1e115a2ba8cf5315511569；REQ SHA=dd2026e7c902167ec51061e36aad9726edaba962；FMT SHA=a10608273e1f61f868c438356315b896cb77a60d。

VOTE: N | P0[1] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: v0.4.15 已关闭 v0.4.14 首次回绕的 Nonce 重用反例，且修正了回滚深度分支。但第二次回绕的音箱侧检测仍有相等值漏检。建议补上发送端第二次回绕前的强制停发规则，再进行复核；脚本仍须在可访问仓库的环境实际运行。
