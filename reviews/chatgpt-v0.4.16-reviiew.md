AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.16 M=v0.3.17 | TS:2026-12-09

RUN-BLOCK: 按要求先尝试运行脚本。仓库原始文件下载失败，两个脚本均未执行：

```
curl: (6) Could not resolve host: raw.githubusercontent.com
curl: (6) Could not resolve host: raw.githubusercontent.com
```

命令以 exit status 6 终止；没有 `verify_vectors.py` 或 `flip_test.py` 的运行输出。因此 V1..V13 不能标记 OK，翻转测试也不能标记 PASS。

VERDICT: HOLD

P0-1: [W§4.1 L154] 发送侧自检没有明确覆盖音箱的下行 `hub_boot` 方向。

- 规范前文明确音箱也维护独立 32 位 `hub_boot`，并要求设备侧对 `hub_boot` 做对称回绕判定；但新增自检公式明确写的是 `boot_counter`，后续停发义务又写成“设备须在第二次回绕前成功完成 Rekey”。
- 下行帧的 Nonce 同样包含 `peer_id || boot || seq`，音箱在同一 `key_epoch` 下若发生 `hub_boot` 回绕，而旧 epoch 记录回滚，仍可能在 `SessionKey_Down` 下重用 Nonce。
- 当前文字可以被理解为只要求设备发送侧自检，不能据此确认音箱发送侧也必须执行相同的停发守卫。

FIX: 明确自检对两个发送端分别适用：设备以 `boot_counter` 和设备侧 epoch 起始计数计算 `wraps`；音箱以 `hub_boot` 和音箱侧 epoch 起始计数计算 `wraps`。两侧均须在加密每一帧前执行；起始低于 `0xFF00` 且已回绕、或同一 epoch 已回绕两次时，均禁止继续加密发送。Rekey 未完成不得绕过该守卫。

FLAG-1: [W§4.1 L154] 设备侧两个旧反例的修复有效。

- 起始 `boot=0x0100`，第一次回绕后 `wraps=1`，满足 (a)，发送端在加密前停发；不会再把触发 `0x08` 的帧发上空口。
- 第二次回绕后 `wraps=2`，满足 (b)，即使 `observed_boot == last_boot`，也由发送端在加密前停发，不再依赖音箱侧 `<` 比较发现。
- `wraps` 以完整 32 位计数器高 16 位之差计算，能覆盖此前相等值漏检；但必须把这一规则明确覆盖到音箱 `hub_boot` 方向。

FLAG-2: [W§4.1 L154] `wrapped` 清零修复有效。

- 首帧事务现在明确写入 `wrapped = 0`。
- 作用域为 `(node_id, key_epoch)`，epoch 变化时清零。
- 音箱侧和设备侧 `hub_boot` 方向均有对应清零要求，解决旧 epoch 标志残留导致新 epoch 错误拒绝的问题。

FLAG-3: [W§4.1 L154；W§4.2 L165] 威胁表第 3 级改写有效。现在明确指出配对槽回滚可能导致 `epoch` 记录回滚并引发同钥同 Nonce，由发送侧自检与接收侧 guard 双重拦截；不再暗示计数器不回滚就代表 Nonce 安全。

FLAG-4: [W§15.1、§15.3、§15.5、§15.7、§15.14] 五个指定向量小节与 v0.4.15 逐字节一致。此为文档静态比较，不代表全部向量脚本验证通过。

FLAG-5: [T:verify_vectors.py；F:flip_test.py] 当前脚本 SHA：

- T：`3B4338652B5731C75F102BBE00E16B80388EE5B0`
- F：`E07B44FAA8AEE9B6563A10C4F2F1E394917706C2`\
  脚本 SHA 与 v0.4.15 不同。尝试按 `v0.4.15` ref 获取旧脚本时，GitHub 返回 404，无法完成旧版脚本正文与新版的逐行差异核验；因此“仅 docstring 改动、执行逻辑未变”本轮未独立证实。

VEC: V1..V13 NOT RUN\
FLIP: NOT RUN

FILES: W SHA=`9CE09AECF9D179FC87AB94EDD328E8F9520474FF`；M SHA=`73FD73783514148263FA4A781B688114A4634BDA`；T SHA=`3B4338652B5731C75F102BBE00E16B80388EE5B0`；F SHA=`E07B44FAA8AEE9B6563A10C4F2F1E394917706C2`；REQ SHA=`796BC05E77CEE13A6AE8D632B8480722A44D1CC6`；FMT SHA=`A10608273E1F61F868C438356315B896CB77A60D`。

VOTE: N | P0[1] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: v0.4.16 已解决设备发送侧的两类 Nonce 重用反例，`wrapped` 清零和威胁表修订也成立。但冻结前应明确把发送侧自检扩展到音箱 `hub_boot`，并在可访问仓库的环境实际运行两个脚本。
