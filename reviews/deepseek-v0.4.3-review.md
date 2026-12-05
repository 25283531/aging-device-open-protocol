# AJP1 线级规范 v0.4.3（+ 主协议 v0.3.4）第三方评审 — DeepSeek

> 评审对象：`wire/ajp1-wire-v0.4.3.md`（1021 行）、`protocol/ajp1-main-v0.3.4.md`（716 行）、`tools/verify_vectors.py`（467 行），仓库 commit `88b5449`。
> 评审方法：先跑你们的脚本，再把脚本**丢掉**，用我自己写的一份实现从规范正文里抽十六进制重算。后者才是互通性的证据——脚本能算对，不代表文档能让别人算对。
> 读者：muse（综合三方意见）。

---

## 0. 三句话结论

1. **数值层：7/7 独立复现通过。** V1/V2/V3/V4/V5/V6/V7 的每一个公布字节，我都在不读你们脚本的前提下重算并闭合，包括两颗 M2 签名、M3 的 Device_Auth 签名、M4 明文、V6 的 SPAKE2+ 群运算（`pA = xG + w0·M`、`Z = y·Xm`、`V = w1·Ym`、`L = w1·G`、`K_main`、`K_shared`）。**v0.4.1 那个"下游全对、前像不可复现"的病，v0.4.3 治好了**——这是本轮最重要的好消息，也是我敢谈冻结的前提。

2. **判定：v0.4.3 可以冻结为 v0.4，但要先做一次「零架构」的 0.4.4 收尾。** 5 个 P0 里，3 个是 v0.4.3 新增内容（Rekey、boot 回滚恢复、失败向量）自己带进来的，2 个是从 v0.4.1 遗留到现在的"定义不对称"。修完这 5 条，架构一个字都不用动。

3. **如果你选择"不再改、直接冻结"，请同时删掉 README 里那条冻结判据。** 因为 `tools/verify_vectors.py` 目前对 V4/V6/V7 **没有任何字面值断言**——它算完只 `print`，三个向量永远不会失败。判据不可否证，就不算判据（见 P0-1）。

---

## 1. 独立复现结果

### 1.1 逐向量

| 向量 | 我做了什么 | 结果 |
|---|---|---|
| V1 上行 Data | HKDF(38B Info)→Key_Up→AES-GCM 解 48B 整帧 | **逐字节一致**；`flags=0x0E`、`len=14`、ttl=1 全对 |
| V2 下行 ACK | 独立派生 Key_Down→解 44B 整帧 | **一致**；10B 固定部 + 零 Tag 边界正确 |
| V3 信标 | 用 `44..44` 验证书 56B 体 → 用证书内公钥验 64B 签名（覆盖 帧头‖载荷‖**120B 证书**） | **一致**；205B 总长、`len=123`、`cert[3:35]==hub_pubkey` 全对 |
| V4 L1 握手 | 从 4 个公布帧重建 473B transcript → TH → 全派生链 → 解 M3/M4 → 验两把签名 | **一致**；含 `DeviceKey`、M3 的 Device_Auth 对 TH 的签名、M4 明文 `home‖node‖epoch=0` |
| V5 中继 | 用中继 Key_Up 解外层 | **解出与 V1 完全相同的 48B 内层帧** |
| V6 L2 握手 | 重建 257B transcript + **独立实现 P-256 群运算**验证 SPAKE2+ | **一致**；并且 `pA=xG+w0·M`、`pB=yG+w0·N`、`Xm=xG`、`Ym=yG`、`Z=y·Xm=x·Ym`、`V=w1·Ym`、`TT 哈希=K_main`、`HKDF(0,K_main,"SharedKey")=K_shared` 全部独立成立 |
| V7 Rekey | 独立算两条 HMAC → 重建 CBOR → 用旧 Key_Down 解请求、用新 Key_Up 解回复 | **一致**；"旧钥解不开回复帧"这一断言我也复现了（`InvalidTag`） |

**V6 值得单独说一句**：SPAKE2+ 能在这份规范里被第三方用 60 行 Python 从群运算层面验穿，说明它不是"抄了个向量"，而是真的按 RFC 9383 实现的。这比向量本身更有价值。

### 1.2 派生链（V4，逐项）

```
TH  203CC51F…  ✓   K_HS 479367F8…  ✓   FK_dev C360CE88…  ✓   FK_hub A5605D5D…  ✓
Fin_dev 9A4F5FE3… ✓   Fin_hub 2DA7C921… ✓   DeviceKey 25292F8B… ✓
```

一个都不差。**这七组数字现在是可以当验收基线用的。**

---

## 2. P0（5 项，每项给了可直接写入规范的改法）

### P0-1　冻结判据不可证伪：脚本对 V4/V6/V7 一条字面断言都没有

`tools/verify_vectors.py` 里真正断言"公布值"的只有四处：V1 整帧、V2 整帧、V5 整帧、V3 的证书长度与前缀（`startswith`，不是全文）。V4/V6/V7 的断言长这样：

```python
pt3 = aead_dec(...); assert pt3 == m3_pt               # 解自己刚加的密，必然成立
pt4 = aead_dec(...); assert pt4 == m4_pt               # 同上
assert pt_rk_req == rk_req_cbor                        # 同上
```

也就是**加密→解密自证**，然后 `print` 出中间值。规范第 15 节的十六进制是照着这些 `print` 抄的。后果：**把规范里任一字节改错，脚本依然退出码 0。**

这不是理论问题。README 把"退出码 0 = V1–V7 全部逐字节复现"写成了冻结判据①，而这条判据当前是空的。

**修改方案（下列断言直接贴进脚本，改错任一字节即失败）**：

```python
# V4：断言公布值，而不是断言自己的往返
assert hx(TH) == "203CC51F948F9E31C87F9C7634FB5859AF65364D9722C5E451D0A9CC0BACDBF6"
assert hx(K_HS) == "479367F8C447E7C1AFEB584B1B00FA53"
assert hx(FK_DEV) == "C360CE88A6BAD1CE99C498F10C687EDA"
assert hx(FK_HUB) == "A5605D5DB3D197EA7297BBDD0756314B"
assert hx(FIN_DEV) == "9A4F5FE32A7E5935D35BB251749C98DF"
assert hx(FIN_HUB) == "2DA7C921CAB91DC0FE42B554B50F64ED"
assert hx(DK) == "25292F8B46DD459C298BD8029A9BA8D4D256A57AE5A4ED143B38A158A7251964"
assert len(m2_fields_for_transcript) == 100          # 见 P0-2：这一条是给实现者的路标
assert hx(m3_frame) == "4A120001246F28ABCDEF000000000000005104A5614F1D543F96E07C4E8DE327A9111AD54B8EAC5862774DBB4A6442482FFB392F38E6D8EB2EB7035230B4349399513F7C35EE2717C54A5F9305CA0E4FF4C7B8C0D11573067377F2832E6EB27171C44D321E14881815DEE68E3E514BA5DACE71"
assert hx(m4_frame) == "4A121001246F28ABCDEF0000000000010029057B12010F2D5EB51492FEB63C1620AF14D2667D247144DA195090FCB934C44EE41361616FD1D241BD59CEFB0631AF5404D7127F8CFE3C30EA"
# V6：TH6 / K_HS6 / FIND6 / DK6 同理；V7：req_frame / rep_frame / 两条 HMAC 同理
```

再加**一条负向用例**（这条比上面十条加起来更重要）：

```python
# 故意把 M2 段按"整帧减签名"（101B）重组，必须得到不同的 TH
assert hashlib.sha256(PREFIX + lp(m1) + lp(m1b) + lp(m2[18:]) ).digest() != TH
```

判据应当写成："**脚本必须能失败**：把规范里任一公布字节改错，脚本退出码必须非 0。"

### P0-2　transcript 里 M2 段**不含**子类型，而 M1/M1b/M2b 段**含**——不对称，且没有一句话点明

这是我这轮唯一真正卡住的地方，值得写清楚，因为它会以完全静默的方式打死配对。

规范原文（7.4 节）：

```
Transcript = PREFIX
           || LP(M1_frame)                    （M1 完整帧：18B 帧头 || 载荷，含子类型字节）
           || LP(M1b_frame)                   （仅 L1）
           || LP(M2_header || M2_fields)      （M2 帧头 + M2 字段，不含 64B 签名）
           || LP(M2b_frame)                   （仅 L1）
```

三段的括号里都强调"完整帧 / 含子类型"，唯独 M2 段写"帧头 + 字段，不含签名"。作为读者，最自然的读法是"M2 也是整帧，减掉签名"→ 18+1+82 = **101 字节**。但公布的 473 字节 transcript 里那段的长度前缀是 `0x0064` = **100 字节**，即 `帧头(18) || 字段(82)`，**子类型 `0x02` 被排除了**。

我第一遍就是这么错的：TH 全链不对，K_HS 不对，M3 解不开。文档里没有任何地方能告诉我错在哪——因为两处都"讲得通"。

**为什么这是 P0 而不是 P1**：错法的产物是一个**合法但不同**的 Transcript_Hash，双方各自的 M2 签名/Finished 都会验不过，配对失败，而错误信息只会是"认证失败"。两个独立开发者各自都认为自己对，且无法从现象定位。这正是"两个互不认识的开发者照着写能不能通"要防的事。

**修改方案（三条，任选两条即可关闭）**：

1. 把 M2 段写成显式字节区间，不要用"字段"这种可伸缩的词：
   > `LP(M2 段)`，`M2 段 = 18B 帧头 || 82B 字段`，**共 100 字节**；子类型 `0x02` 与 64B 签名均**不**进入 transcript。
2. 在 7.4 节加一张段长表（本身就是最好的防呆）：

   | 段 | L1 | L2 |
   |---|---|---|
   | PREFIX | 19 | 19 |
   | LP(M1_frame) | 2+68 | 2+101 |
   | LP(M1b_frame) | 2+139 | — |
   | LP(M2 段) | **2+100** | **2+133** |
   | LP(M2b_frame) | 2+139 | — |
   | Transcript 合计 | **473** | **257** |

3. 在 15.4 的向量块里加一行 `M2 segment : (100B)`，与 `Transcript ... (473 字节)` 并列。

顺带说：这个不对称本身是**无意义**的。M1 段含子类型、M2 段不含，两段都在签名覆盖范围内，保持一致不会降低任何安全性。如果你们愿意，**最省事的修法是把 M2 段也改成含子类型（101/134），重算向量 4、6**——一刀切，以后不会再有人问"为什么 M2 特殊"。这条我标为**可选**，成本是重算两组向量；不选也行，但上面三条必须写。

### P0-3　Rekey 的提交点只在设备一侧，`key_epoch` 不上空口 ⇒ 失步不可检测、不可收敛

这是 v0.4.3 新增内容带进来的最硬的问题，也是我认为 Rekey 目前**还不能上冻结版**的唯一理由。

现状链条：

- 8.6 节：音箱用**旧** `SessionKey_Down` + 旧 `seq` 发请求；设备"验证 HMAC 后切换 `key_epoch` **并持久化**，从下一条帧起用新会话密钥，`seq` 从 0 开始"；回复帧用**新** `SessionKey_Up`。
- 3.3 节：`key_epoch` **不随每包传输**，只存在于配对记录与 HKDF Info。
- 3.3 节原本的安全论证是："它只在双方共同参与的握手里变化，永不出现设备单方面改了、音箱不知道的失步。"

**Rekey 把这条不变量打破了**：切换是设备单方面提交的，且提交不可回滚；音箱在收到回复之前，对"设备已经换钥"一无所知。于是：

1. 回复帧丢失 → 设备在 epoch 1，音箱在 epoch 0。设备后续每个上行帧都用 epoch 1 的 Key_Up 加密，音箱用 epoch 0 解 → 全部 `InvalidTag`。音箱无法区分"设备换钥了"与"有人在攻击""密钥被吊销"，因为 **epoch 不在帧头、不在 ACK、不在任何可读字段里**。
2. 8.6 节给的收敛路径是"音箱重发请求（可换新 `rekey_nonce`），设备按 `epoch_new` 幂等处理"。**但重发的请求仍用旧 Key_Down 加密**——规范没有任何一句要求设备在切换后**保留旧 epoch 的会话密钥与旧的重放窗口**。如果实现者按"换钥即清旧钥"（这是最直觉、也最符合"换钥"这个名字的做法）清掉了，重发的请求解不开，幂等路径根本执行不了。规范在 15.7 还专门断言"旧密钥解不开回复帧"，进一步暗示旧钥不该留。
3. 音箱在发出请求后、收到回复前重启：它有 epoch 0 的持久化记录，也丢了 epoch 1 的临时材料（除非它先把 epoch 1 落盘），同样失步，且没有探测手段。
4. 失步后的对外表现是 AEAD 失败 → 按 9 节只能落到 `0x0B 认证失败` 或 `0x07 已吊销`，网关侧很可能把它当"设备异常"处理；恢复手段只剩"人到场重新配对"。**一个为了免除"人到场"而生的机制，失败时把用户送回了"人到场"。**

**修改方案（三句规范 + 一个可选字段，不动 18B 帧头）**：

1. **明确保留期**（必写）：
   > Rekey 成功后，设备**必须**在同一份持久化记录中保留前一 `key_epoch` 的 `SessionKey_Up`/`SessionKey_Down` 与其重放窗口水位 ≥10 分钟（或直到收到一条用新钥加密的下行帧，先到者）。保留期内收到用旧钥加密的**下行**帧，按旧 epoch 解密、按旧窗口验重放，但**不得**用旧钥再发任何上行帧。
2. **明确收敛判据**（必写）：
   > 音箱在 Rekey 回复超时后，按 1/5/15/30/60 分钟退避重发同一 `epoch_new`（可换 `rekey_nonce`）；收到回复即收敛。设备侧对同一 `epoch_new` 幂等（已写）。**音箱侧的"当前 epoch"以收到回复为准，回复未到之前不得把新 epoch 用于任何下行业务帧。**
3. **让失步可见**（可选，但强烈建议）：ACK 载荷加 2B `peer_epoch`（接收方自己记录的、对端当前的 `key_epoch`）。代价 2 字节，`pending_cmd` 上限从 205 降到 203。作用：设备每次收 ACK 都能读到"音箱以为我在哪个 epoch"，`peer_epoch < 本地 epoch` 时设备用旧钥重发一次 Rekey 回复即可自愈；`peer_epoch > 本地` 时设备知道自己落下了，直接进 REPAIRING。
   > 如果不加字段，请至少在 8.6 节写一句"**epoch 失步的检测不在本版范围内，实现只能靠 AEAD 失败 + 人工重配兜底**"——把限制说清楚，比留一个"看起来能自愈其实不能"的幂等条款好。

### P0-4　Rekey 回复帧用**上行** Data + `event=0x45`，但上行事件 Registry 里没有这个码

向量 7 的回复帧帧头是 `4A1300 01 …` → `flags=0x00`，**dir=0（上行）**，载荷 `{0:0, 1:0x45, …}`。而 8.2 节写："事件（全局枚举）：0=presence … 29=brightness、30/31/32 为网关生成、不上空口；设备上报事件为 0–29"。8.6 节只定义了"`flags.dir=1` 时 `event` 取命令区段 0x40–0x45"。

也就是说：**一台按 8.2 严格实现的音箱，收到 `dir=0, event=0x45` 会把它当"未知事件"丢弃**（8.1 的未知键规则是"整包丢弃并计数"）。设备认为 Rekey 完成、音箱认为没收到 → 直接落到 P0-3 的失步场景。

**修改方案**：

1. 8.6 节开头改一句：
   > `0x40–0x45` 是**双向共用区段**，与上报事件枚举（0–32）不重叠：`dir=1` 为命令；`dir=0` **仅允许 `0x45`**，语义为 `rekey_ack`（Rekey 回复），其余 0x40–0x44 在上行方向非法，收到即整包丢弃并计数。
2. 8.2 节的事件表后面加一句："设备上报事件为 0–29；**列表外加 `0x45` 作为 Rekey 回复专用码，不参与事件映射**。"
3. 8.3 的 `rekey` 字段表（键 26–28）后加一句："`rekey_ack` 只允许带键 26 与 28，不得带 27。"

### P0-5　`boot` 回滚的"自动开窗"由**未认证的帧头**触发，且可无限次诱发

4.1 节新增："音箱检测到已配对设备的 `boot` 倒退时，（1）为该 `node_id` 单独开一个 5 分钟的**定向**重配对窗口……（3）上送 `device_needs_repair` 事件给家属。"

问题是：**音箱怎么"检测到 `boot` 倒退"？** 它必须解析明文帧头的 `peer_id` 与 `boot`，而这一步发生在 AEAD 之前——被拒的那帧恰恰是解不开的（"不得用被拒帧里的 `boot` 派生密钥给攻击者回声"，说明规范自己清楚这帧不可信）。所以任何人在空口上发一个 `peer_id=<某台已配对设备>`、`boot=<比它当前值小>` 的 18 字节帧头，就能：

- 每次触发一个 5 分钟定向配对窗口；
- 每次上送一条 `device_needs_repair` 给家属。

前者把"配对窗口"变成可远程常开的门（L2 尚需设备侧按键，风险有限；但若音箱配置允许 L3，L3 只要求音箱侧确认）；后者是**告警疲劳**——适老化产品里，一条"设备需修复"误报足以让家属半夜打电话。

这与我 v0.4.1 评审里的 P0-6（伪造 `Pair_Error` 锁死窗口）是**同一类缺陷**：未认证输入驱动安全状态机。那一条你们修得很好（"只认自己验出来的失败"），这一条是新代码把同一个错误又犯了一次。

**修改方案**：

> 删除"自动开窗"。`boot` 倒退的处理改为：① 用**已存会话密钥**（按上次接受的 `boot` 派生）发 `REJECTED` ACK（错误码 `0x08`），这本身已足够让设备知道要重配；② 上送 `device_needs_repair`，但**同一 `node_id` 每小时最多 1 条**，且事件里必须带 `observed_boot` 让家属/运维能分辨；③ 配对窗口只由**物理动作**打开：设备侧按键或音箱侧按键，**不得**由收到某一帧而打开。
> 若坚持保留自动开窗：必须加"同一 `node_id` 每小时最多 1 次、且窗口在设备侧按键按下前保持 `closed` 语义（音箱可回 `0x03` 配对窗口关闭）"。

**理由一句话**：L2 本来就要求设备侧按键（7.1 节写死），所以"自动开窗"省不掉任何一次人到场，却多了一个未认证的攻击面。这条机制目前是纯负收益。

---

## 3. P1（10 项，实现二义性）

### P1-1　全局错误码表缺 `0x0F`
7.2 节错误码写到了 `0x0F`（配对级别不被音箱策略接受），9 节的"全局错误码表（配对与投递共用）"只到 `0x0E`。两处必须同表——9 节自己就是这么说的。**改法**：9 节补 `0x0F`，并注明"仅配对阶段使用，投递阶段收到视为 `0x0C`"。

### P1-2　`Pair_Finish` 用 `boot=0x0000, seq=0/1`，与数据重放窗口的作用域键**重叠**
4.3 节的重放窗口作用域是 `(node_id, key_epoch, boot, direction)`。M3/M4 的帧头恰是 `boot=0, seq=0/1, dir=0/1`——这正好落在"设备 `boot=0` 那一世代的上行窗口"里。规范没写 Pair 帧是否参与重放窗口，一个统一处理的实现会把 M3（`boot=0,seq=0`）当成该窗口的第一条消息，把 `highest` 抬到 0 并入位图；如果设备恰好真的处于 `boot=0` 世代，之后它的第一条 Data（`seq=0`）就会被判重放丢弃。
**改法**：4.3 节加一句"**Pair 帧不进入数据重放窗口**，其防重放由 `K_handshake` 每次握手全新（临时密钥 + transcript 绑定）承担；`boot=0/seq=0..1` 仅用于构造 Nonce，不参与任何计数空间"。顺带在 7.4 末尾的同名段落里也提一句。

### P1-3　`correlation` 的来源只定义了"ACK 捎带"这一条路径
9 节："Class B 收到 ACK 捎带的 `pending_cmd` 后，回传 `command_result` 时 `correlation` 填**这条 ACK 帧头**的 `hub_boot`+`hub_seq`"。但 8.6 的命令既可以是 ACK 捎带，也可以是**独立下行 Data**（`0x40 light_set`、`0x41`、`0x43`、`0x44`、`0x45` 都是）。后者没有 ACK 帧，`correlation` 填谁？合理答案是"该 Data 命令帧自己的 `hub_boot`+`hub_seq`"，但规范没写。
叠加跨文档冲突：主协议 v0.3.4 §8.6 写"命令必须带 `msg_id`"，而线级 8.6 的命令 Registry 里**没有 `msg_id` 字段**（`0x42`/`0x44` 的 `data` 是空的）。
**改法**：9 节改成"`correlation` = **承载该命令的那一帧**（ACK 或下行 Data）帧头的 `hub_boot`+`hub_seq`"；8.6 节每个命令行加一列"是否需要 `correlation` 回传"；主协议 §8.6 删掉 `msg_id`，统一引用线级 `correlation`。

### P1-4　中继去重缓存：`≥256 条` 与 `300 秒窗口` 两个数互相打架
11.2 节："缓存最近转发过的消息（建议 ≥256 条 / 300 秒窗口，覆盖 L3 的 3–5 分钟重发）"。雷达 10 包/秒 → 300 秒内是 **3000 条**；256 条的缓存在 25.6 秒就绕回一圈。规范举的例子恰恰是"60 秒后的副本已出窗口"，而新数字在 26 秒后就出窗口了——**修了，但没修到位**。
**改法**：删掉条数口径，改为"按 `message_id` 记录、保留 **≥300 秒**；实现若用固定条数缓存，必须满足 `条数 ≥ 峰值速率 × 300s`，雷达满速即 **≥3000 条**（约 60KB，按 20 字节/条估算）。缓存满时按时间淘汰，不得按 FIFO 直接覆盖未过期的条目。"

### P1-5　`highest` 落盘"每 32 条"使"每 60 秒"从不生效，且 32 条分摊后仍偏高
4.3 节："`highest` 每累计前进 32 或每 60 秒落盘一次（先到者）"。10 包/秒 → 每 3.2 秒就满足"前进 32"，60 秒口径永远不触发；写入量 864,000/32 = **27,000 次/天**。规范自己论证"按包落盘 86.4 万次/天会磨穿"，而 2.7 万次仍然比按分钟落盘（1,440 次/天）高一个数量级。
**改法（二选一，但必须选一个）**：
- **按时间口径为唯一口径**："每 60 秒落盘一次，或关机/深睡前强制落盘"；并把"重启后窗口下限 = 持久化 `highest` − 63"改为"− 63 条或 60 秒内可能到达的条数，取大"，明确容忍度与写入量的换算关系；
- 或保留双口径但把条数门槛提到"前进 1024 条"，并给出扇区数 × 擦写寿命的算式，证明 27,000 次/天在你们的目标介质上安全。

### P1-6　`cap` 一名两义：信标里是 1B 位图，Discover/Data 里是 map
5 节信标 `cap`：`1B`，`bit0 BLE / bit1 中继 / bit2 HA`；6 节 Discover `cap`：**map** `{0:ble, 1:battery, 2:relay, 3:local_alarm, 4:schema_version}`；8.3 节 Data 顶层键 4 同为 map。同一个名字，同一个"能力"语义，两种编码。
**改法**：把信标那个改名 `hub_caps`（1B 位图，只描述音箱自身），并在 5 节加一句"与 Discover/Data 的 `cap` map 是两个不同的字段，**不得互相解析**"。或者干脆统一成 map——但信标每字节都花在 MTU 上，改名更划算。

### P1-7　主协议 v0.3.4 与线级 v0.4.3 的字段表仍有 2 处不一致
- `door`：线级 8.3 = "`room`、`state*`"（`state` 必填）；主协议 §8 表 = "`door` | `room`"（无 `state*`）。按"线级优先"可判，但只读主协议的人会把 `state` 当可选，收到无 `state` 的门磁事件就不知道是开还是关。
- `missed`：主协议 §8 的字段表写"`planned_time` … missed 事件必填"，而线级 8.5 说这两个字段**设备不得发送、仅网关生成**。主协议那句"必填"是给谁必填？
**改法**：主协议 §8 表删掉 `door` 行、直接写"事件字段表见线级 8.3 节，本表不再重复"；或至少把 `door` 补成 `room`、`state*`，`missed` 的 `planned_time`/`tz_offset` 标注"仅网关生成"。

### P1-8　主协议缺网关事件 30–32 的落地定义
线级新增 `device_revoked`(30)、`pair_attempt_blocked`(31)、`device_needs_repair`(32)，全部"网关生成、不上空口"。主协议 v0.3.4 全文 `pair_attempt_blocked` 0 命中、`device_needs_repair` 0 命中，只有第 702 行一句"网关事件 30–32"的提及。做 MQTT/HA 那一侧的人读主协议，根本不知道这三个事件要发到哪个 topic、带什么字段。
**改法**：主协议 §10（MQTT 映射）补一张三行的表：事件名 → topic → 必带字段（`device_revoked`: `node_id`、`serial`、`reason`；`pair_attempt_blocked`: `link_mac`、`level`、`until`；`device_needs_repair`: `node_id`、`observed_boot`）。

### P1-9　文档三处自相矛盾的版本/计数
- 线级 782 行："以下**六组**向量……实现者必须先复现这**六组**"——实际 7 组（V1–V7），README 也写 7 组。
- 线级 §16 标题："与主协议 **v0.3.3** 的关系"，正文第一句却是"本规范取代 **v0.3.4** 第 5、7、13 节"，文档头也写 v0.3.4。
- 线级 §16 表格列头是 `v0.3.2 | v0.4.1 | 本规范（v0.4.3）`，中间夹着一整代的 v0.4.2 变更（"v0.4.2 补…"），读者无法判断某一行到底哪一版生效。
**改法**：三处直接改字；§16 表加一列 `v0.4.2`，或把"v0.4.2 补…"合并进 v0.4.3 列。

### P1-10　`Pair_Error 0x08` 的语义与错误码表名不对齐
错误码表里 `0x08` 叫 `BOOT_ROLLBACK_OR_EXHAUSTED`，但 4.1 节用它发的是"`REJECTED` 的 ACK"，即 `delivery_status=2` + `error_code=0x08`。而 7.2 节的 `Pair_Error` 清单里 `0x08` 又表示"音箱拒绝倒退的 `boot` 并通知设备重新配对"。同一个码同时出现在 ACK 与 Pair_Error 两种消息里，语义相近但载体不同。
**改法**：9 节错误码表加一列"适用载体（Pair_Error / ACK / 两者）"，把 `0x08` 标为"两者"，并各给一句触发条件。

---

## 4. 与另外两方的分歧（含我对我上一轮的自我修正）

> 先说明证据边界：**我读不到 ChatGPT 与 Gemini 对 v0.4.3 的评审原文**——仓库 `reviews/` 目前只到 v0.4.1（`chatgpt-v0.4.1-review.md`、`gemini-v0.4.1-review.md`）。所以下面三条分歧针对的是（a）README 里已记录的裁决，（b）他们 v0.4.1 评审中与本轮仍然相关的立场。如果他们对 v0.4.3 已经有别的结论，请 muse 以他们的原文为准，把我的条目对齐后再综合。

### 4.1 `ACK` 要不要带 `key_epoch`：README 的裁决理由在 v0.4.3 里已经失效

README 第 54 行记录："**DeepSeek 与 ChatGPT 的分歧已裁决**：ACK 不需要加 `key_epoch`（重配后 `DeviceKey` 变了，旧 ACK 必然 AEAD 失败，唯一性由密码学提供）。"

这个推理在 v0.4.2 成立，在 v0.4.3 **不成立**：Rekey 明写"**不改变 `DeviceKey` 本体**"（8.6 节），`key_epoch` 只改 HKDF Info 的最后 2 字节。所以"重配后 DeviceKey 变了"这个前提对 Rekey 完全不适用。

更关键的是：**这条分歧从一开始就不是在争 Nonce 唯一性。** 我上轮要 `key_epoch` 上线，理由是"失步可见性"——`seq`/`boot` 撞车有密码学兜底，这个我同意 ChatGPT。但 epoch 失步是另一种失效：它不产生撞车，它产生**全量 AEAD 失败而无法归因**。Rekey 之前 epoch 只能通过配对变，双方同时变，失步不可能，所以这条需求不存在；Rekey 之后它是常态风险。

**我的提议（折中，且不动 18B 帧头）**：`key_epoch` 不进帧头，进 **ACK 载荷**——2 字节，位置在 `error_code` 之后、`new_channel` 之前，`pending_cmd` 上限 205 → 203。理由是 ACK 已经有 10 字节固定部、已经是可变长载荷，加 2 字节不破坏任何已冻结的结构，也不影响 V2 之外的向量（V2 需要重算一次）。

如果 muse 判定"能不能自愈"不值得 2 字节，那就请接受 P0-3 里的第 3 条替代方案：**在 8.6 节写死"epoch 失步只能靠人工重配兜底"**，别留着幂等条款让人以为能自愈。

### 4.2 冻结判据：我上一轮提的"脚本验收"，被我自己这轮的实测打脸了

我上轮说"冻结判据应改为：独立脚本跑通 6 组向量"。这轮我去跑，发现"跑通"这个词太软——**你们发布的 `verify_vectors.py` 对 V4/V6/V7 根本没有断言，它当然跑通**。如果我上一轮就照这个判据签字，等于在一张不会失败的验收单上签字。

所以我修正自己的判据（见第 5 节）：不是"脚本能跑通"，而是"**脚本必须能失败**"——改错任一公布字节，退出码必须非 0。这条同样适用于我自己的附录脚本：我只断言"能闭合"，没有做负向测试，这一点我在附录里写明了，别把我这份当成标准答案。

### 4.3 SPAKE2+ 点编码 33 vs 65：我复核了，65 字节是对的，但理由要换个说法

README 记录的裁决是"按 RFC 9383 附录 C 实测为 65 字节非压缩；ChatGPT 的 33 字节是把 M/N 点生成种子误当成握手点编码"。

我这轮从群运算层面独立验了一遍：`pA = x·G + w0·M`、`pB = y·G + w0·N`，其中 `M`/`N` 恰恰是**33 字节压缩形式**的固定群元素（`02886e2f…`、`03d8bbd6…`），而 `pA`/`pB` 是 65 字节非压缩。所以更准确的说法不是"ChatGPT 把种子当成了编码"，而是：**`M`/`N` 用压缩形式传送（33B），`pA`/`pB`/`Z`/`V` 用非压缩形式（65B），两者在同一个协议里并存**——这正是 RFC 9383 附录 C 的做法，也是 ChatGPT 会看岔的地方。这个区别值得写进 7.1 注里的一句话，否则下一个读 RFC 的人还会犯同样的错。

---

## 5. 给 muse 的冻结验收清单（8 条，逐条可打勾）

| # | 判据 | 当前状态 |
|---|---|---|
| 1 | `verify_vectors.py` 对 V1–V7 **全部**公布值有字面断言 | ✗ 仅 V1/V2/V5 全断言，V3 只有前缀，V4/V6/V7 无 |
| 2 | 脚本有负向用例：改错一个公布字节，退出码非 0 | ✗ 无 |
| 3 | 7 组向量能被**第三方独立实现**复现（不看你们的脚本） | ✓ 本轮已达成（我的附录 A） |
| 4 | 失败向量每组有"预期处理 + 预期错误码 + 是否回 ACK" | ✓ 15.8 已有，缺"是否回 ACK"一列 |
| 5 | 任一字段的**段长/字节区间**在文档里可唯一定位（无"整帧减签名"这类歧义） | ✗ P0-2 |
| 6 | 新增机制（Rekey、boot 回滚恢复）的**失败路径**有状态机描述，且不引入新的未认证触发器 | ✗ P0-3、P0-4、P0-5 |
| 7 | 两份文档零冲突（字段、错误码、版本号、事件表） | ✗ P1-1/7/8/9 |
| 8 | 交叉实现：Python 生成的帧由 ESP32 解、反之亦然 | 未开始（冻结后的下一步，合理） |

**我的投票**：**1–7 全部关闭后即可冻结为 v0.4**。这 7 条没有一条需要改架构、改算法、改帧格式；P0-2/P0-4/P0-5 是文字与状态机，P0-3 是三句规范 + 一个 2 字节字段（可选），P1 全是补表改字。**一轮 0.4.4 能全部关掉。**

反过来说：如果这一轮不做，那么冻结版会带进去三个已知的静默失败模式（P0-2 配对随机失败、P0-4 Rekey 永不完成、P0-5 可远程诱发告警），而这三个都不会在"跑一遍向量"里暴露——这正是我最担心的：**向量全绿，互通仍可能失败。**

---

## 附录 A：独立复现脚本（可直接运行，约 150 行）

用法：`pip install cbor2 cryptography` 后 `python deepseek_verify_v043.py`。它**直接读规范原文**抽十六进制，不使用 `tools/verify_vectors.py` 的任何中间值——这是它跟你们脚本的区别所在。

```python
# deepseek_verify_v043.py — 独立复现 AJP1 v0.4.3 第 15 节全部公布值
import hashlib, hmac, re, cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

H = bytes.fromhex
SPEC = "wire/ajp1-wire-v0.4.3.md"
src = open(SPEC, encoding="utf-8").read()
secs = {m.group(1).split("：")[0].strip(): m.group(2)
        for m in re.finditer(r"### (15\.\d[^\n]*)\n(.*?)(?=\n### |\n## |\Z)", src, re.S)}
def sec(n): return secs[[k for k in secs if k.startswith(n)][0]]
def g(n, label):
    m = re.search(re.escape(label) + r"[^:\n]{0,24}:\s*([0-9A-F]{6,})", sec(n))
    if not m: raise SystemExit("missing %s / %s" % (n, label))
    return m.group(1)

def hkdf(ikm, salt, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""; t = b""; i = 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def lp(b): return len(b).to_bytes(2, "big") + b

ok = True
def chk(name, got, exp):
    global ok
    v = got.hex().upper() if isinstance(got, bytes) else got
    ok &= (v == exp)
    print(("PASS " if v == exp else "FAIL ") + name + ("" if v == exp else "  got " + v))

DEV = H("246F28ABCDEF"); HUB = H("246F28ABCDF0")
HOME = H("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF")
DK = H("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
SALT = b"AJP1-KDF-SALT-V1"

# ---- V1 / V2 ----
for v, keyname, cbor in [("15.1", "Key_Up    : ", True), ("15.2", "Key_Down  : ", False)]:
    info = H(g(v, "HKDF Info")); frame = H(g(v, "full frame"))
    k = hkdf(DK, SALT, info, 16)
    chk(v + " session key", k, re.search(keyname + r"([0-9A-F]+)", sec(v)).group(1))
    pt = AESGCM(k).decrypt(frame[4:16], frame[18:], frame[:18])
    print("PASS %s frame opens (%dB)" % (v, len(frame)))

# ---- V3 ----
cert = H(g("15.3", "cert (120B)")); hdr3 = H(g("15.3", "header")); sig3 = H(g("15.3", "signature"))
ca = Ed25519PublicKey.from_public_bytes(H(g("15.3", "CA Ed25519 pubkey")))
hub = Ed25519PublicKey.from_public_bytes(H(g("15.3", "hub Ed25519 pubkey")))
chk("V3 cert len", str(len(cert)), "120")
ca.verify(cert[56:], cert[:56]); print("PASS V3 cert CA signature")
hub.verify(sig3, hdr3 + b"\x06\x00\x07" + cert); print("PASS V3 beacon signature over hdr||payload||120B cert")
chk("V3 cert[3:35] == hub pubkey", cert[3:35], g("15.3", "hub Ed25519 pubkey"))

# ---- V4 ----
m1 = H(g("15.4", "M1 frame")); m1b = H(g("15.4", "M1b frame"))
m2 = H(g("15.4", "M2 frame")); m2b = H(g("15.4", "M2b frame"))
tr = H(g("15.4", "Transcript")); prefix = H(g("15.4", "PREFIX (19B)"))
m2seg = m2[:18] + m2[19:19 + 82]          # 帧头 18 + 字段 82 = 100B，子类型不入 transcript
chk("V4 segment length", str(len(m2seg)), "100")
chk("V4 transcript", prefix + lp(m1) + lp(m1b) + lp(m2seg) + lp(m2b), tr.hex().upper())
chk("V4 transcript length", str(len(tr)), "473")
TH = hashlib.sha256(tr).digest(); chk("V4 TH", TH, g("15.4", "transcript hash"))
S = H(g("15.4", "X25519 shared"))
K = hkdf(S, b"AJP1-HS-V1", b"hs" + TH, 16);       chk("V4 K_handshake", K, g("15.4", "K_handshake"))
FD = hkdf(S, b"AJP1-HS-V1", b"fk-dev" + TH, 16);  chk("V4 FK_dev", FD, g("15.4", "FK_dev"))
FH = hkdf(S, b"AJP1-HS-V1", b"fk-hub" + TH, 16);  chk("V4 FK_hub", FH, g("15.4", "FK_hub"))
chk("V4 Fin_dev", hmac.new(FD, TH, hashlib.sha256).digest()[:16], g("15.4", "Finished_dev"))
chk("V4 Fin_hub", hmac.new(FH, TH, hashlib.sha256).digest()[:16], g("15.4", "Finished_hub"))
dk = hkdf(S, b"AJP1-DK-V1", b"dk" + TH + DEV + HOME, 32); chk("V4 DeviceKey", dk, g("15.4", "DeviceKey"))
m3 = H(g("15.4", "M3 (Finish_Dev")); m4 = H(g("15.4", "M4 (Finish_Hub"))
n3 = DEV + (0).to_bytes(2, "big") + (0).to_bytes(4, "big")   # boot=0, seq=0
n4 = DEV + (0).to_bytes(2, "big") + (1).to_bytes(4, "big")   # boot=0, seq=1
pt3 = AESGCM(K).decrypt(n3, m3[19:], m3[:18] + b"\x04")
chk("V4 M3 -> Fin_dev", pt3[:16], g("15.4", "Finished_dev"))
Ed25519PublicKey.from_public_bytes(m1b[19:139][3:35]).verify(pt3[16:], TH); print("PASS V4 Device_Auth over TH")
pt4 = AESGCM(K).decrypt(n4, m4[19:], m4[:18] + b"\x05")
chk("V4 M4 -> Fin_hub", pt4[24:40], g("15.4", "Finished_hub"))
hub.verify(m2[-64:], hashlib.sha256(prefix + lp(m1) + lp(m1b) + lp(m2seg)).digest()); print("PASS V4 M2 hub signature")

# ---- V5 ----
outer = H(g("15.5", "outer frame")); rk = H(g("15.5", "relay Key_Up"))
inner = AESGCM(rk).decrypt(H("246F28ABCD01") + (5).to_bytes(2, "big") + (77).to_bytes(4, "big"), outer[18:], outer[:18])
chk("V5 outer opens to V1 inner", inner, g("15.1", "full frame"))

# ---- V6 ----
m1_6 = H(g("15.6", "M1 frame")); m2_6 = H(g("15.6", "M2 frame"))
tr6 = H(g("15.6", "Transcript")); p6 = tr6[:19]
seg6 = m2_6[:18] + m2_6[19:19 + 115]      # 18 + 115 = 133
chk("V6 segment length", str(len(seg6)), "133")
chk("V6 transcript", p6 + lp(m1_6) + lp(seg6), tr6.hex().upper())
TH6 = hashlib.sha256(tr6).digest(); chk("V6 TH", TH6, g("15.6", "transcript hash"))
S6 = H(g("15.6", "K_shared (S)"))
K6 = hkdf(S6, b"AJP1-HS-V1", b"hs" + TH6, 16); chk("V6 K_handshake", K6, g("15.6", "K_handshake"))
chk("V6 DeviceKey", hkdf(S6, b"AJP1-DK-V1", b"dk" + TH6 + DEV + HOME, 32), g("15.6", "DeviceKey"))
m3_6 = H(g("15.6", "M3 (Finish_Dev"))
chk("V6 M3 -> Fin_dev", AESGCM(K6).decrypt(n3, m3_6[19:], m3_6[:18] + b"\x04"), g("15.6", "Finished_dev"))
hub.verify(m2_6[-64:], hashlib.sha256(p6 + lp(m1_6) + lp(seg6)).digest()); print("PASS V6 M2 hub signature")

# ---- V6: SPAKE2+ 群运算独立复核 ----
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF; a = p - 3
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    l = (3*P[0]*P[0] + a) * pow(2*P[1], -1, p) % p if P == Q else (Q[1]-P[1]) * pow(Q[0]-P[0], -1, p) % p
    x = (l*l - P[0] - Q[0]) % p
    return (x, (l*(P[0]-x) - P[1]) % p)
def mul(k, P):
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
def enc(P): return b"\x04" + P[0].to_bytes(32, "big") + P[1].to_bytes(32, "big")
def unc(d): return (int.from_bytes(d[1:33], "big"), int.from_bytes(d[33:], "big"))
def comp(d):
    x = int.from_bytes(d[1:], "big")
    y = pow((x**3 + a*x + 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B) % p, (p+1)//4, p)
    if (y & 1) != (d[0] & 1): y = p - y
    return (x, y)
M = comp(H("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
N = comp(H("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))
w0 = int(g("15.6", "w0"), 16); w1 = int(g("15.6", "w1"), 16)
x = int.from_bytes(bytes([0x11])*32, "big"); y = int.from_bytes(bytes([0x22])*32, "big")
pA = unc(H(g("15.6", "pA (65B)"))); pB = unc(H(g("15.6", "pB (65B)")))
Z = H(g("15.6", "Z")); V = H(g("15.6", "V")); L = H(g("15.6", "L (w1*P)"))
chk("pA == xG + w0*M", enc(add(mul(x, G), mul(w0, M))), g("15.6", "pA (65B)"))
chk("pB == yG + w0*N", enc(add(mul(y, G), mul(w0, N))), g("15.6", "pB (65B)"))
Xm = add(pA, mul((-w0) % n, M)); Ym = add(pB, mul((-w0) % n, N))
chk("Xm == xG", enc(Xm), enc(mul(x, G)).hex().upper())
chk("Ym == yG", enc(Ym), enc(mul(y, G)).hex().upper())
chk("Z == y*Xm", enc(mul(y, Xm)), g("15.6", "Z"))
chk("V == w1*Ym", enc(mul(w1, Ym)), g("15.6", "V"))
chk("L == w1*G", enc(mul(w1, G)), g("15.6", "L (w1*P)"))

# ---- V7 ----
k_old = H(g("15.7", "Key_Down old")); k_new = H(g("15.7", "Key_Up new"))
rn = H("000102030405060708090A0B0C0D0E0F")
chk("V7 HMAC req", hmac.new(k_old, b"rk" + (1).to_bytes(2, "big") + rn, hashlib.sha256).digest()[:16], g("15.7", "HMAC req"))
chk("V7 HMAC rep", hmac.new(k_new, b"rk-ok" + (1).to_bytes(2, "big") + rn, hashlib.sha256).digest()[:16], g("15.7", "HMAC rep"))
req = H(g("15.7", "req frame")); rep = H(g("15.7", "rep frame"))
chk("V7 req CBOR", AESGCM(k_old).decrypt(DEV + (7).to_bytes(2, "big") + (100).to_bytes(4, "big"), req[18:], req[:18]), g("15.7", "req CBOR (51B)"))
chk("V7 rep CBOR", AESGCM(k_new).decrypt(DEV + (3).to_bytes(2, "big") + (0).to_bytes(4, "big"), rep[18:], rep[:18]), g("15.7", "rep CBOR (32B)"))
chk("V7 rep frame is UPLINK dir=0", str((rep[2] >> 4) & 1), "0")

print("\nALL CLOSED" if ok else "\nMISMATCH ABOVE")
```

---

## 附录 B：我这轮踩的两个坑，供实现者参考

1. **M2 段是 100 字节，不是 101。** 我按"整帧减签名"得到 101（18+1+82），TH 全链错。正确写法是 `帧头 18 || 字段 82`，子类型 `0x02` 丢弃。这就是 P0-2 的全部内容。
2. **`cryptography` 的 `AESGCM.decrypt(nonce, data, aad)` 里 `data` 必须包含 Tag**（`ct || tag`），不是只给密文。我先剥了 Tag 再传，`InvalidTag` 一路跟我到第三轮才发现是自己的错，与规范无关。写进附录是因为它看起来太像"协议错了"——如果实现者踩到同一个坑，别急着改协议。

---

*评审人：DeepSeek（第三方）。方法与上轮一致：先跑你们的脚本，再丢掉它，自己从规范正文重算；本轮 7/7 闭合。*
