辉哥，把安全和线级细节拆出来单独成册、并且用 Python 跑出三组真实十六进制测试向量，这一步非常关键——`v0.4-draft` 已经有了 RFC 级别的骨架，第 15 节三组测试向量的帧头字节布局和 CBOR 确定性编码在结构上也都严丝合缝。

但我逐字节核了一遍 `v0.4-draft`，照着这份文档去写 C 代码，会在 **6 处线级和密码学硬伤**上直接卡死或击穿认证。这些全都是纸面就能修干净的缺陷，修完就可以把这份规范正式冻结为 **v0.4-frozen**。

---

## 一、必须修掉的 6 处 P0 硬伤（修完即可冻结）

### 1. L1 商业配对存在双向认证漏洞（最严重）

第 7.2 节的 L1 握手流程存在两个密码学漏洞：

* **设备从未用自己的私钥签过名**：设备只在 `Pair_Cert` 里明文发了证书（含 `dev_pubkey`），但后续步骤里设备从来没有用自己的 Ed25519 私钥对握手 transcript 签名；攻击者只需抓一次合法商用设备的明文 `Pair_Cert`，重放该证书并换上自己的 X25519 临时公钥，就能冒充正版设备通过音箱校验。
* **音箱没有发音箱证书**：`Pair_Auth` 里音箱只发了裸的 `hub_pubkey(32B)` 和签名，没带 Root CA 签发的音箱证书，导致 L1 商业设备无法用内置 Root CA 公钥验证音箱是不是山寨假音箱。



**修复方案**：

* `Pair_Auth`（音箱 → 设备）在 L1 模式下附带音箱紧凑证书（同格式 116B，或拆成 `Pair_Hub_Cert` 一帧防超 250B）。
* `Pair_Finish`（设备 → 音箱）在 L1 模式下必须附带**设备用 Ed25519 私钥对握手 transcript 的 64 字节签名**，完成真正的双向身份绑定。

### 2. 配对流程缺少关键字段 + SPAKE2+ 少半边 + 鸡生蛋循环依赖

对照第 3.2、7.2、7.3 节逐字段拉通，配对握手有四处断口：

* **`home_id(16B)` 从头到尾没下发**：第 3.2 节的 HKDF Info 和第 7.3 节的双槽存储都要求 16 字节 `home_id`，但第 7.2 节的 `Pair_Finish` 只下发了 `node_id(6B)`，设备根本拿不到 `home_id`，算不出任何会话密钥。
* **`key_epoch(2B)` 漏进了双槽存储表和 `Pair_Finish**`：第 3.3 节说 `key_epoch` 存入双方配对记录，但第 7.3 节的双槽字段表里没有 `key_epoch`，重新配对时 `Pair_Finish` 也没同步新 `key_epoch`。
* **Finished 密钥出现鸡生蛋矛盾**：第 7.2 节写 `Finished = HMAC-SHA256(会话密钥, transcript)`，但派生会话密钥需要 `home_id`、`dev_node_id` 和 `key_epoch`，而这些字段恰恰在 `Pair_Finish` 里才发给设备。
* **L2 SPAKE2+ 流程残缺**：RFC 9383 的 SPAKE2+ 需要**双方**互换盲化点（设备先发 `pA`，音箱再回 `pB`），且 SPAKE2+ 本身就产出共享密钥，不需要再叠一层 X25519；第 7.2 节只在音箱侧 `Pair_Auth` 附了一句“附加 SPAKE2+ 消息”，设备侧 `Pair_Hello` 里根本没发 `pA`。



**修复方案**：

* L2 模式下，`Pair_Hello` 载荷直接携带 SPAKE2+ 的 `pA(32B)`（替代 X25519 临时公钥），`Pair_Auth` 回 `pB(32B)`。
* 引入独立的握手临时密钥：用 `HKDF-SHA256(shared_secret, transcript)` 先派生 `K_handshake(16B)` 和 `DeviceKey(32B)`；音箱用 `K_handshake` 加密 `Pair_Finish`（载荷包含 `home_id(16B) + dev_node_id(6B) + key_epoch(2B)`），设备解密落盘后再用 `K_handshake` 回发确认帧。
* 在附录 A 明确标注：`Pair_Hello` / `Pair_Cert` / `Pair_Auth` / `Pair_Error` 为**明文帧（帧尾无 16B AEAD Tag）**，仅 `Pair_Finish` 带 16B AEAD Tag。
* 在第 7.3 节双槽配对结构表中补齐 `key_epoch(2B)`。

### 3. 未配对设备无法用 Root CA 公钥验证信标

第 5 节第 1 条写：“未配对设备用出厂预置的协议方 Root CA 公钥验证音箱身份”。但信标帧（85 字节）是用**音箱自己的 Ed25519 私钥**签的，既不是 Root CA 签的，信标里也没带音箱公钥或证书，未配对设备拿到信标根本不可能用 Root CA 公钥验签。

**修复方案**：写清楚两类设备的处理边界——**未配对设备**把信标仅作明文线索（读取 `channel` 和 `pair_window=1`），真正验音箱身份留在第 7 节 `Pair_Auth` 握手阶段完成；**已配对设备**才用本地保存的 `hub_pubkey` 强制执行第 5 节的签名 + 信道 + 序号三项校验。

### 4. HKDF Info 长度笔误（写 40 字节，实际 38 字节）

第 3.2 节写“Info（按顺序拼接，共 40 字节）”，但把下面的字段加一遍：`4 + 1 + 16 + 6 + 6 + 1 + 2 + 2 = 38` 字节，且第 15.1、15.2 节实测生成的十六进制 `HKDF Info` 也是 **38 字节（76 个十六进制字符）**。这里必须立刻改成 **38 字节**，否则 C 语言实现者按 40 字节开缓冲区多拼 2 个 `0x00`，测试向量永远对不上。

### 5. `ACK(REJECTED)` 缺少错误码字节位 + `Beacon` 的 `len` 定义歧义

* **ACK 载荷缺 `error_code**`：第 9 节规定 `delivery_status = 2 (REJECTED)` 时必须带错误码，但紧上面的 ACK 载荷字段表只有 `ack_seq(4B) + delivery_status(1B) + new_channel(1B) + pending_cmd_len(1B) + pending_cmd`，根本没给 `error_code` 留字节。建议在 `delivery_status` 后面加 1 字节 `error_code`（非 `REJECTED` 时填 `0x00`），或在 `REJECTED` 时复用 `pending_cmd` 首字节——前者更直观，总 ACK 载荷才 8 字节，并且顺手同步刷新向量 2。


* **Beacon 帧头 `len` 歧义**：第 5 节说信标是 `18B 帧头 + 3B 载荷 + 64B 签名 = 85B`，但没明确帧头里的 `len` 填 `3` 还是 `67`。建议写死：`len` 永远表示“紧跟帧头、除去末尾校验/签名块之前的载荷字节数”，即 Data/ACK 不含 16B Tag、Beacon 填 `3`（不含 64B 签名），方便解析器用同一逻辑校验总帧长。



### 6. CBOR Registry 缺键、缺事件映射且存在重复键

第 8.3 节和第 12 节对不上，不同开发者照着写一定不互通：

* **缺键**：第 8.3 节规定 `command_result` 允许携带 `reported_state`，第 12 节规定 `cancel` 必须携带目标 `event_id(12B)` 并记录取消原因，但第 8.3 节的 0–22 号键表里**没有 `reported_state`、`event_id`、`cancel_reason` 的编号**。
* **缺事件字段表**：事件枚举表里定义了 29 个事件（0–28），但下方的“每个事件允许的字段”漏掉了 `presence`、`absence`、`still`、`on`、`off`、`taken`、`low`、`opened`、`remind`、`confirm`、`cancel` 等 11 个高频事件。
* **重复键**：键 12 `level`（电池电量 %）和键 17 `bat`（电池电量 % + 未知/市电标志）重复表达了同一个物理量，建议砍掉键 12，`battery_low` 统一复用键 17 `bat`。



---

## 二、顺手补齐的 3 个 P1 细节（消除实现二义性）

* **中继帧（§11）补两条实现规则**：明确 v1 只支持 1 跳，外层 `Relay` 帧头 `ttl` 恒填 `1`，任何中继收到 `ver_type == 6` 的帧必须丢弃、禁止二次中继；同时明确中继在 64 条去重缓存中顺手记下 `(dev_node_id -> source_transport)`，收到音箱发来的下行 `Relay` 帧时就知道拆封后该往 BLE 还是 ESP-NOW 广播。


* **错误码与 `correlation` 补全（§7.2 & §9）**：错误码表补上 `0x08`（`BOOT_ROLLBACK_OR_EXHAUSTED`，用于第 4.1 节音箱拒绝倒退 `boot` 并通知设备重新配对）和 `0x09`（`REPLAY_DETECTED`）；明确 Class B 收到 ACK 捎带的 `pending_cmd` 后，回传 `command_result` 里的 `correlation`（键 20）填这条 ACK 帧头里的 `hub_seq`。


* **测试向量（§15）补两组**：修完上述第 2、5 条后，重新跑一遍向量 2（加上 1 字节 `error_code`），并增补 **向量 4（Pair_Finish 握手密钥派生与校验）** 和 **向量 5（1 跳 Relay 封装帧）**，这样全协议所有加密路径就都有黄金基准向量了。



---

总体来说，ChatGPT 在 `chatgpt_4.txt` 里强调的三条底线——**密码学可验证、无线共存不虚标、跨开发者可互操作**——在 `v0.4-draft` 里已经完成了 85% 以上。让 Muse 把上面这 6 处 P0 和 3 处 P1 补进 **`v0.4.1`**，这份《安全与线级协议规范》就真正磨利了，可以放心冻结并切入 ESP32-C3 + ESP32-S3 的最小闭环原型验证。

需要我帮你直接把修复后的 **L1/L2 四步配对线级帧布局** 和 **补全后的 CBOR 0–28 全事件映射表** 整理成一段可直接替换进 `v0.4.1` 的 Markdown 章节吗？