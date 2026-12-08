AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.13 M=v0.3.14 | TS:2026-12-08

VERDICT: HOLD

P0: 无。

P1: 无。四项改动经静态核对，未发现新的规范性缺陷。

FLAG-1: [W§15 L834] 第二处向量组数已修正。原句现在两处均为“十三组”，与 V1–V13 一致。全文检索未发现其他实际规范正文中的“十二组”残留；修订说明中提及旧措辞属于历史记录。

FLAG-2: [W L3；M§11.2；M v0.3.12] `home_id` 引用写为“自 v0.3.12 起”准确。v0.3.12 已包含首次建家时随机生成 128 位 `home_id`、持久化保存及禁止从硬件身份派生的规则；v0.3.14 保持该规则。使用历史起始版本而非每次更新当前版本号是合理的。

FLAG-3: [W§4.1 L154；W§3.3] 抗回滚表述收窄正确：

- 单独回滚 `boot_counter`、而 `key_epoch` 与 epoch 起始计数不变时，WRAP 不会由 0 变为 1。
- 配对记录回滚可能改变比较结果，但若只有一端回滚，双方活动 `key_epoch` 不一致，旧 epoch 帧不能通过当前活动 epoch 的接收条件。
- `boot > 0x00FF` 只能排除 `0x00xx` 起点，不能单独证明 epoch 来自回绕前 Rekey；合法性仍由 §3.3 的回绕前 Rekey 规则保证。新措辞准确，没有再把守卫条件描述成充分证明。

FLAG-4: [F:flip_test.py L69-L89] 基线检查有效。翻转前先执行未修改的 `verify_vectors.py`，只有 exit 0 才继续；预先损坏的验证脚本不会再把所有翻转误报为捕获。静态检查确认失败时会输出指定的基线失败信息。**未能实际运行回归注入**，因此不把作者报告的 0.2 秒回归结果当作本次实测。

FLAG-5: [W§15.1–§15.14] 与 v0.4.12 逐节比较，14 个向量/失败场景小节全部字节一致；未发现向量内容变更。`verify_vectors.py` 的 DOC 字典静态统计为 143 个唯一键，与文档声明一致。

FLAG-6: [M 正文；M 修订记录] 主协议 live 引用已统一为 v0.4.13。v0.4.12 只保留在历史修订记录和本次修订背景中，不构成当前引用滞后。

RUN-BLOCK: **两个脚本均未实际运行。** 已尝试从仓库下载执行文件，但运行容器无法解析 GitHub Raw 域名。实际终端输出：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
```

因此没有以下命令的实际输出行：

```
python3 tools/verify_vectors.py
python3 tools/flip_test.py
```

不能把静态核对、向量字节未变化或作者提供的回归结果记作脚本通过。

VEC: V1..V13 NOT RUN\
FLIP: NOT RUN

FILES: W SHA=dff2bf35eabc0c1db0fe1c3b085357c0f62d1e66；M SHA=eba0adb95c8e10a3e186338d276ef73e776963e4；T SHA=75f3d2c7c63409db4cc0e480b931362e5f375319；F SHA=97652f7d8ce04a0a64a06c429e5dc0878f041c01。

VOTE: N | P0[0] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: v0.4.13 的四项修订在静态审查层面均可接受，上一轮三个 P1 已得到针对性处理。本轮不再提出新的 P0/P1；但冻结判据明确要求两个脚本实际运行成功。当前执行环境无法取得本地文件，故暂不投冻结票。
