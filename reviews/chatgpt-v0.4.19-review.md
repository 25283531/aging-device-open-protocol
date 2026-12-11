AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.19 M=v0.3.20 | TS:2026-12-11

RUN-BLOCK: 已按要求优先尝试下载仓库并运行脚本。实际输出：
curl: (6) Could not resolve host: raw.githubusercontent.com
curl: (6) Could not resolve host: raw.githubusercontent.com
命令退出状态：6。下载在首个线级规范文件处中止；`python3 tools/verify_vectors.py` 和 `python3 tools/flip_test.py` 均未执行。不能报告脚本输出，也不能将向量或翻转测试标为 OK。

AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.19 M=v0.3.20 | TS:2026-12-11

VERDICT: HOLD

P0: []
P1: [1]

FLAG-1: [W§4.1 发送侧回绕自检] 16/32 位歧义修正有效。
- `wraps` 明确由本方完整 32 位计数器的高 16 位差值计算。
- (a)(b) 的当前 `boot` 与起始 `boot` 明确是帧头 16 位值；起始值取 epoch 起始 32 位计数器的低 16 位。
- 因此关闭三种误读：把 32 位起始计数直接与 `0xFF00` 比较导致 (a) 漏防；把当前 32 位计数用于 (b) 导致合法回绕后帧误停；用 16 位值计算 `wraps` 导致其恒为 0。
- 设备、音箱、中继三类发送方的 32 位计数器映射均已明确；中继仅适用于其发送的上行外层 Relay 帧。

FLAG-2: [W§2 flags 表；W§2 逐帧规则；W§11.1；W§11.2] 外层 WRAP 语义修正有效。
- 上行外层 Relay 的 bit5 表示中继自身 `relay_boot` 回绕状态。
- 下行外层 Relay 的 bit5 表示音箱自身 `hub_boot` 回绕状态。
- 内层帧保留自己的 WRAP，不再被外层 bit5 覆盖。
- §11.2 新增音箱对上行外层帧的回绕判定：当前活动 epoch、epoch 首条认证帧 `relay_boot ≥ 0xFF00`、外层 WRAP=1、`last_relay_boot ≥ 0xFF00`、回绕后 `observed_relay_boot < 0xFF00`；满足后重建基线并重置新世代窗口。每 `(relay_node_id,key_epoch)` 有 `wrapped` 标志，第二次回绕重建拒绝；旧 epoch 不触发重建。
- §4.1 的设备侧 `hub_boot` 回绕判定同理，覆盖下行外层发送方为音箱的计数域。

P1-1: [W§11.2 中继外层回绕判定] 接收侧回绕规则仍缺少明确的失败分支与基线持久化要求。
- 当前规则只规定满足完整回绕条件时如何重建基线；没有明确规定当前活动 epoch 中 `observed_relay_boot < last_relay_boot`、但 WRAP=0 或其他回绕资格条件不满足时必须拒绝，且不得按新 boot 世代建立重放窗口。
- §11.2 的通用规则按 `(relay_node_id,key_epoch,relay_boot,direction)` 分窗口，并称旧 boot 延迟帧一律拒绝，但没有把这条规则与新增回绕判定的失败分支连接起来。不同实现者可能分别选择拒绝，或为该低 boot 建立新窗口，行为不一致。
- 新增的 `last_relay_boot` 基线也没有明确写出必须持久化，以及与重放窗口、`wrapped` 标志原子提交。仅持久化各 `relay_boot` 的窗口，不等于持久化了判断新旧 boot 世代所需的跨世代基线。

FIX: 建议在 §11.2 补充：
1. 对当前活动 epoch，`observed_relay_boot < last_relay_boot` 时，只有完整满足本节回绕条件且 `wrapped=0` 才能重建；否则拒绝该帧，不得重置或新建该 boot 世代的窗口。
2. `last_relay_boot`、该世代重放窗口及 `wrapped` 必须按规定原子持久化；epoch 首帧建立基线时也须原子提交，持久化失败则安全故障、不转发/不接受加密帧。

FLAG-3: [M§1；M§正文 live 引用] 主协议版本已同步到线级规范 v0.4.19；未发现本轮引用同步问题。

FLAG-4: [W§15.1、§15.3、§15.5、§15.7、§15.14] V1/V3/V5/V7/V13 五个指定向量小节与 v0.4.18 逐字节一致。仅完成这五个小节的静态比较，不代表全量向量验证。

RUN-BLOCK: 已先尝试下载仓库并运行脚本。`raw.githubusercontent.com` DNS 解析失败，curl 退出状态 6；下载链在首个文件处中止。两个脚本均未执行，没有可报告的脚本输出行。GitHub 文件接口取得了规范、主协议、脚本及评审请求，但这不等于在本地运行脚本。

VEC: V1..V13 NOT RUN
FLIP: NOT RUN

FILES:
- W SHA=939144B0BE6D725FC8CAAA1C2B1EB05438DAF9C1
- M SHA=06FEAC70ED6B87F4880DC7CFD8E5767E68ED7221
- T SHA=A36D860A7C11607ED278E46606F29515F1D10A69
- F SHA=B6EBAF9858A4D0B905E151B0C208A08298923649
- REQ SHA=1279D31A350C7C389D65F10BC7F12C4113C32054
- FMT SHA=A10608273E1F61F868C438356315B896CB77A60D

VOTE: N | P0[0] P1[1] | VEC[NOT RUN] | FLIP[NOT RUN]

NOTE: 本轮两项主要修订在静态规范层面成立，但 Relay 接收侧对不满足回绕条件的低 boot 帧缺少明确拒绝规则，且跨世代基线的持久化要求未写明。补齐该状态机边界后再评冻结；强制脚本因仓库下载失败未运行，本轮不投冻结票。
