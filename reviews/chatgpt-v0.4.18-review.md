AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.18 M=v0.3.19 | TS:2026-12-11

RUN-BLOCK: 已按要求优先尝试下载仓库并运行两个脚本。实际结果：
curl: (6) Could not resolve host: raw.githubusercontent.com
curl: (6) Could not resolve host: raw.githubusercontent.com
命令退出状态：6。下载在首个线级规范文件处中止；`python3 tools/verify_vectors.py` 和 `python3 tools/flip_test.py` 均未执行。当前环境无法取得脚本运行条件，不能报告脚本输出，也不能将向量或翻转测试标为 OK。

AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.18 M=v0.3.19 | TS:2026-12-11

VERDICT: HOLD

P0: []
P1: [1]

FLAG-1: [W§4.1 发送侧回绕自检；W§2 flags 表；W§11.1；W§11.2] 中继发送侧自检已纳入，发送方范围、计数器及用途界定正确：
- 中继以自己的完整 32 位 `relay_boot` 和本方 `epoch` 起始计数计算 `wraps`。
- 自检仅适用于中继发送的上行外层 Relay 帧；下行外层帧由音箱发送，仍由音箱的 `hub_boot` 自检覆盖。
- 中继须将 `epoch` 起始 `relay_boot` 与 `key_epoch` 原子持久化。
但存在一个接收侧配套缺口，列为 P1-1，见下。

P1-1: [W§2 flags 表；W§4.1 发送侧回绕自检；W§11.1–11.2] Relay 外层 WRAP 仍定义为“复制内层帧 bit5”，而本版新增的中继自检使用的是中继自己的 `relay_boot`。两者不是同一个计数器域。

反例：
1. 内层设备尚未回绕，内层 Data 的 WRAP=0。
2. 中继自己的 `relay_boot` 在当前 `key_epoch` 内发生第一次 16 位回绕；按本版自检规则，回绕后的 `relay_boot < epoch 起始 relay_boot`，仍允许发送。
3. 中继按 §11.1 构造外层 Relay 帧，外层 bit5 复制内层 WRAP，因此仍为 0。
4. 音箱收到的外层 `relay_boot` 已从高值降到低值，但外层 WRAP=0。规范没有定义如何将这次合法的中继回绕与旧世代延迟帧区分，也没有为中继外层帧定义对应的回绕基线重建规则。

§11.2 虽规定重放窗口按 `(relay_node_id, key_epoch, relay_boot, direction)` 分域，但仅凭分域无法判定低 `relay_boot` 是合法新世代还是旧帧。发送侧自检能防止中继自身重复 Nonce，却不能单独解决接收侧世代识别。

建议：明确 Relay 外层 bit5 的语义应表示外层发送方自己的回绕状态（上行中继使用 `relay_boot`；下行音箱使用 `hub_boot`），内层帧保持原样并独立保留其 WRAP；同时补齐音箱对中继外层回绕的认证后基线更新及旧世代拒绝规则。若设计坚持外层 bit5 必须镜像内层，则需定义另一种不歧义的中继世代识别机制。

FLAG-2: [W§4.1 发送侧回绕自检] 音箱侧停发范围修订有效。命中 (b) 时，停发仅针对该 `key_epoch` 对应的设备；其他设备仍按各自的 `(epoch 起始 hub_boot, hub_boot)` 计算，不会因单个设备触发条件而被全网停发。

FLAG-3: [W§4.1 发送侧回绕自检] Rekey 时点措辞修订有效。由“第二次 16 位回绕前”改为“回绕后 boot 再次到达 epoch 起始 boot 之前”，与 (b) 的禁发边界一致，避免误读为第二次回绕前仍可继续使用完整一圈。

FLAG-4: [W§15.1、§15.3、§15.5、§15.7、§15.14] 五个指定向量小节与 v0.4.17 逐字节一致。此为静态文本比较，不代表全量向量脚本验证。

RUN-BLOCK: 已先尝试下载并运行脚本，但 `raw.githubusercontent.com` DNS 解析失败，命令退出状态 6。两个脚本均未执行，无可报告的脚本输出行。

VEC: V1..V13 NOT RUN
FLIP: NOT RUN

FILES:
- W SHA=FF5878666224688D7AB4870D8CBB39496DDF0F46
- M SHA=9979C9B20FB3B692F58D7588844DE7BA99F6C6DA
- T SHA=E9A377273E66D0345E11306C90E6AB5A28800DEE
- F SHA=FD27C163AF408AD6DC9D3405B2E4856302AED9D1
- REQ SHA=7B72111171F78D99390B4F7A4CCC10E0B52889FF
- FMT SHA=A10608273E1F61F868C438356315B896CB77A60D

VOTE: N | P0[0] P1[1] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: 本轮限定改动中，音箱停发范围与 Rekey 时点措辞修订成立；中继发送侧自检也已补入，但 Relay 外层 WRAP 仍镜像内层，未表达中继自身的回绕状态，接收侧因而缺少无歧义的世代识别规则。该 P1 修复前不建议冻结。另因运行环境无法取得仓库，两个强制脚本未执行，本轮不投冻结票。
