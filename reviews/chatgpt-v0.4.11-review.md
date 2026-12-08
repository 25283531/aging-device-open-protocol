AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.11 M=v0.3.12 | TS=2026-12-08

VERDICT: **HOLD**

**P0-1 — WRAP 与 Rekey 的规范边界不一致。** [W§3.3；W§4.1；W§15.14]

- §3.3 仍规定 `boot` 从 `0xFFFF` 回绕到 `0x0000` 前必须先完成 Rekey 或重新配对，禁止静默回绕。
- §4.1 和 V13 却定义了同一 `key_epoch` 内发生回绕后，接收方接受 `WRAP=1` 帧并重建基线的路径。
- 这两条规则没有明确谁是例外：设备是否可以在 Rekey 未完成时发送 WRAP 帧？接收方接受该帧后，设备是否必须立即 Rekey？

另有一个相关边界需要写死：WRAP 是单向布尔状态，第一次回绕后一直为 1。若同一 epoch 再次发生 16 位回绕，旧回绕世代中未曾被接收的 `WRAP=1` 延迟帧，也可能满足当前的 `last_boot ≥ 0xFF00` 条件，被误当成新一轮回绕。§4.3 的窗口按 boot 分开，无法单凭窗口排除从未接收过的旧世代帧。[W§4.1；W§4.3]

**FIX：** 明确 WRAP 路径是 Rekey 失败时的一次性恢复例外，并规定同一 epoch 最多允许一次 16 位回绕；接受该回绕帧后必须在继续正常通信前完成 Rekey。若希望允许同一 epoch 多次回绕，则必须增加能区分回绕世代的认证信息，单一 WRAP 位不足以完成区分。

**P1-1 — DOC 抽值总数与脚本实际字典不符。** [T:verify_vectors.py L56–65；T:verify_vectors.py L241–389]

脚本变更说明声称 DOC 总数为 141，但当前 `DOC = { ... }` 中实际有 **137 个键**，其中 V13 新增的四项已经计入。静态统计不是 141。请核对遗漏的四项或修正说明；在字典数量与声明一致前，不应把 141 项抽值记为已覆盖。

**P1-2 — V13 后的文档版本残留。** [W§15；W§16]

- §15 开头仍写“以下十二组向量”，但现在已有 V1–V13。
- §16 汇总表头仍为“本规范（v0.4.9，含 v0.4.2–v0.4.9 累积）”，未同步到 v0.4.11。

建议分别改为十三组向量，以及 v0.4.11 累积版本说明。

**FLAG — WRAP 的抗回滚表述需要收窄。** [W§4.1]

WRAP 位受 AEAD AAD 认证，确实不能由未持有会话密钥的攻击者直接改写。但“计数器回滚就会清除 WRAP”并非对所有回滚状态都成立：如果恢复出的计数器仍高于 epoch 起始计数的高 16 位，WRAP 仍为 1。应明确防护依赖完整 32 位计数器的单调持久化；不能把 WRAP 位本身描述为能够检测所有 NVS 回滚。

**静态核对 — Flip-test 分类。** [W§15；T:flip_test.py]

对当前 W§15 按 `flip_test.py` 中的正则和范围进行文本统计，得到：

- `lines with >=8 hex`：153
- `label:HEX lines`：137
- `non-label lines`：16
- `total hex strings`：167

这与脚本 docstring 声明的分类数量相符。**但这只是静态计数，不代表翻转测试已运行或 137 行均已实际 exit 1。**

**VEC：V1..V13 NOT RUN。**

按你的要求尝试获取文件并运行两个命令，但执行环境无法解析 `raw.githubusercontent.com`，因此未能把仓库文件放入本地执行目录，也未能运行脚本。实际环境错误：

```
URLError <urlopen error [Errno -3] Temporary failure in name resolution>
```

依赖安装也因网络不可用失败：

```
ERROR: Could not find a version that satisfies the requirement cbor2 (from versions: none)
ERROR: No matching distribution found for cbor2
```

因此没有 `verify_vectors.py` 或 `flip_test.py` 的实际输出行，不能伪报测试通过。

FILES: W SHA=`0CCF5DE3AFF2918FE98D33534D2C3AA2A35805BD`；M SHA=`236AE05B4C573FAE306F4BE1BFC20CD0EC0F1EAA`；T SHA=`945938F24BAC2430E61EE89966774D00FF69ED8F`；F SHA=`75B3704184B1F22324FEE8C2F57FD444DF62C8EA`。

VOTE: **N | P0[1] P1[2] | VEC[NOT RUN]**

NOTE: v0.4.11 的 WRAP 设计解决了“回绕后首个成功上行已经到 `0x0100`”这一特定场景；但回绕与 Rekey 的规范边界尚未闭合，且实际测试没有运行。当前不投冻结票。
