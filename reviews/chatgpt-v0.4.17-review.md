AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.17 M=v0.3.18 | TS:2026-12-10

RUN-BLOCK: 已先尝试按要求下载仓库并运行脚本，但 `raw.githubusercontent.com` DNS 解析失败：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
curl: (6) Could not resolve host: raw.githubusercontent.com
```

下载链在首个文件处中止，退出状态 6。`python3 tools/verify_vectors.py` 和 `python3 tools/flip_test.py` 均未执行。不能报告脚本输出，也不能把向量标为 OK。

VERDICT: HOLD

P0: []\
P1: []

FLAG-1: [W§4.1 L154] (b) 新判据修复有效。以 V13 的 epoch 起始 `boot=0xFF05` 为例：

- 首圈：`wraps=0`，允许。
- 第一次回绕后：`wraps=1`，`boot=0x0100 < 0xFF05`，允许，V13 的回绕后首帧仍可通过。
- 当 `wraps=1` 且 `boot` 到达 `0xFF05`，满足禁发条件，恰好在首圈相同 boot 世代再次使用前阻止加密。
- `wraps≥2` 一律禁发，覆盖第二圈中 `boot<0xFF05` 的值。

等价规则 `wraps=0` 全放行、`wraps=1` 仅允许 `boot<起始 boot`、`wraps≥2` 全禁，与“不重复 `(wraps, boot)`”一致。此前 `wraps≥2` 才禁发的整圈延迟漏洞已关闭。

FLAG-2: [W§4.1 L154] 音箱下行自检补充有效。已明确：

- 设备端使用 `boot_counter` 和设备侧 epoch 起始计数。
- 音箱端使用 `hub_boot` 和音箱侧 epoch 起始计数。
- 音箱须将 epoch 起始 `hub_boot` 与 `key_epoch` 原子持久化。
- 两侧均须在每一帧加密前执行相同判据；音箱未完成 Rekey 不得继续发送下行加密帧。

FLAG-3: [W§4.1 L154；W§3.2] GCM 理由改写正确。没有再声称恢复的 `H` 可以伪造任意 boot 世代的帧。相同密钥、相同 Nonce 下，两条密文满足 `C1⊕C2=P1⊕P2`，直接泄露明文关系；因此即使后续 guard 会拒收该世代，也不能允许触发 Nonce 重用的密文发出。

FLAG-4: [W§4.1 L154] 起始计数不可用时，已从“不得置 WRAP=1”扩展为“禁止加密任何帧并进入恢复”。自检缺少必要输入时不再允许以 WRAP=0 继续发送，修复有效。

FLAG-5: [M§1；W§4.1] 主协议 v0.3.18 的 live 引用已同步到线级规范 v0.4.17；未发现本次改动造成的引用滞后。

FLAG-6: [W§15.1、§15.3、§15.5、§15.7、§15.14] 五个指定向量小节与 v0.4.16 逐字节一致。仅完成这五个小节的静态比较，不能替代全量脚本验证。

RUN-BLOCK: 两个脚本均未运行。当前环境无法解析 `raw.githubusercontent.com`，所以没有脚本输出行；不能声称向量验证或翻转测试通过。

VEC: V1..V13 NOT RUN\
FLIP: NOT RUN

FILES:

- W SHA=`2D6302C0D8D11C6216EC3CD56D3DD6291ED24674`
- M SHA=`AEDA1529AB06A1415F67CD44BDD89E93C431B685`
- T SHA=`077FA830F97BB7A6F30A9B84F836800225542EB3`
- F SHA=`9DC6F44A7B596AFDF354647FE6090D7B723AD1D7`
- REQ SHA=`A108132BD845610633E53A44028EDC8C89BAA2CF`
- FMT SHA=`A10608273E1F61F868C438356315B896CB77A60D`

VOTE: N | P0[0] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: 本轮声明的四项修订经静态核查均成立，未发现新的 P0/P1。但评审请求明确要求实际运行两个脚本后再投冻结票；当前环境无法取得脚本运行条件，因此暂不投冻结票。
