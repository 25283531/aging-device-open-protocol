AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.12 M=v0.3.13 | TS:2026-12-08

VERDICT: HOLD

P0：无。

P1-1: [W§15 L834] 向量组数仍有版本残留 | FIX: 将“实现者必须先复现这十二组向量”改为“这十三组向量” | EV: 同一节标题及前句已明确为十三组；§16 L1179 也写明 13 组。属于明确的文档不一致。

P1-2: [T:flip_test.py L76-L91、L117-L124] 翻转测试可能把验证脚本自身故障误判为“篡改已捕获” | FIX: 开始翻转前先运行一次未修改的 `verify_vectors.py`，必须确认基线 exit 0；翻转后还应确认失败来自预期的断言，而非任意非零退出码 | EV: 当前代码仅在 `r.returncode == 0` 时记为未捕获，其他所有非零退出码都算捕获。若验证脚本因断言以外的原因始终失败，标签行仍可能全部被报告为已捕获。缺少基线成功检查。

P1-3: [W§4.1 L154] 抗回滚表述仍过于绝对 | FIX: 将“ NVS 回滚只会保持或清除 WRAP，不会把 0 置成 1”限定为“仅回滚 `boot_counter`、且 `key_epoch` 与 `epoch` 起始计数保持不变时” | EV: `boot_counter` 是独立 NVS 键，而 `epoch` 起始计数与 `key_epoch` 原子持久化。若配对记录回滚到旧的 `epoch` 起始计数，而独立 `boot_counter` 仍处于较新的高 16 位世代，比较结果可能从 `0` 变为 `1`。当前活动 epoch 检查可能阻止对端接受该帧，但不能据此断言 WRAP 本身在所有 NVS 回滚状态下都不会从 0 变 1。

FLAG-1: [W§3.3 L132；W§4.1 L154；W§8.6 Rekey 小节；M§5.4] WRAP/Rekey 边界已闭合。§3.3 将“回绕前完成 Rekey”明确为在回绕前打开新 epoch；§4.1 将 WRAP 路径限制在满足首帧守卫条件的 epoch，并限制每个 epoch 至多一次回绕；§8.6 明确回复帧占用新 epoch 的序号 0，接受回绕帧后不要求立即 Rekey。合规实现没有必须同时违反两条规则的状态，也没有可借 WRAP 跳过预防性 Rekey 的路径。

FLAG-2: [W§15.14 L1137-L1153；T:verify_vectors.py L1044-L1081] V13 的场景与构造自洽。Rekey 回复是 epoch=1 的首条认证上行帧，`boot=0xFF05`、`seq=0`、`flags=0x00`，因此守卫 `0xFF05 > 0x00FF` 成立；回绕后帧为 `boot=0x0100`、`seq=0`、`flags=0x2E`。HMAC 输入为 `SessionKey_Up=B95A4B9ADD03AA3BFC67713FAC43CC27`、`"rk-ok"||0001||000102030405060708090A0B0C0D0E0F`，独立计算结果 `75A06B0DCB98D6D4EBCAC141D3F94ACD`，与文档一致。

独立复算（不是脚本运行结果）：

- [W§15.14 L1143-L1146] Rekey 回复 CBOR 为 32B；使用文档给出的 Key、Nonce、18B AAD 和 CBOR，AES-GCM 输出与公布的 66B 帧密文及 Tag 一致。
- [W§15.14 L1150-L1151] 使用公布的回绕后 Key、Nonce、AAD 和向量 1 的 14B CBOR，AES-GCM 输出与公布的 48B 帧密文及 Tag 一致。
- [T L1057-L1066、L1074-L1080] 脚本对上述 HMAC、CBOR、整帧及 WRAP 位改变后的 Tag 都有断言。

FLAG-3: [W§2；W§4.1 L154] bit5 定义完整。Beacon 固定 0；Discover、Pair 固定 0；Data、ACK、Probe 按发送方回绕状态；Relay 外层镜像内层。没有未定义的帧类型 bit5 取值。抗回滚说明则需按 P1-3 收窄。

STATIC:

- [T:verify_vectors.py] DOC 字典静态统计：143 个键声明，143 个唯一键；与文档声明 143 一致。未发现 v0.4.11 的 141/137 计数问题。
- [W§15；W§16 L1179] 静态统计：155 行含 ≥8 hex，其中 139 个标签行、16 个非标签行，共 170 个 hex 字符串；与 §16 声明一致。这不是翻转测试实际通过的证据。
- [M§1；M§5；M§7；M§8；M§11；M§13] 主协议正文 live 引用已统一到 v0.4.12；保留的 v0.4.11 引用位于修订历史，属于历史记录，不算滞后引用。

VEC: V1..V13 NOT RUN | FLIP NOT RUN

RUN-BLOCK: 按要求尝试先获取仓库文件，再运行两个脚本；执行环境无法解析 GitHub Raw 域名，文件未能下载到本地执行目录。实际终端输出：

```
FETCH wire/ajp1-wire-v0.4.12.md
curl: (6) Could not resolve host: raw.githubusercontent.com
```

因此没有 `verify_vectors.py` 或 `flip_test.py` 的实际输出行。上面的 V13 独立密码学复算和静态计数不能替代这两个脚本的运行结果；不将其记作 OK。

FILES: W SHA=6b21de389a98cad22e89bf5577817688e5dd3ea4；M SHA=db98f42ed6c11d28fd476ee3d0422b989a8d91fc；T SHA=d89a471fcae01bfd6e9446d5eb6f67c64a47e662；F SHA=33f30fdcf9d44536878c211372dada4bdf9bf9ae。

VOTE: N | P0[0] P1[3] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: v0.4.12 对上轮 WRAP/Rekey 主要歧义的修订有效，V13 的新首帧也通过了独立 HMAC 与 AES-GCM 复算。但仍有一处向量组数残留、一处翻转测试的假阳性风险，以及一处过宽的抗回滚断言；更重要的是，作者要求的两项实际运行尚未完成。当前不投冻结票。
