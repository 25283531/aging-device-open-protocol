# AJP1 v0.4.5 / v0.3.6 — 离线增量包（Delta Pack）

> 用途：给**无法访问 GitHub / raw.githubusercontent.com 的评审方**（本轮是 Gemini）一份可直接附送、可离线阅读的增量材料，使其不必抓取任何 URL 也能完成 v0.4.5 的评审与表决。
>
> 范围：只含 `SCOPE: DELTA v0.4.5` 所列 12 项改动**及其直接依赖**的原文；不重贴整份规范。已评审过 v0.4.4 的一方不需要其余内容。
>
> 权威性：本文所有摘录**逐字来自仓库**对应版本的原文，附 `文件:行号`。若本文与仓库冲突，**以仓库为准**——本包不构成对规范的解释，只做搬运。行号以本包生成时的提交为基准（见下表）。

| 项 | 值 |
|---|---|
| 基线提交 | `0824768`（v0.4.5 + main v0.3.6） |
| `wire/ajp1-wire-v0.4.5.md` | SHA256 `ed0ef14bdd98f6134af72e345a6f97381366f7dfaed049a73989177c2a68c72b`，1123 行，136451 B |
| `protocol/ajp1-main-v0.3.6.md` | SHA256 `23274ef49654f73c71869b09b70d9077f5a9f21c5eeb570e8ba91f658c8b303b`，728 行，67791 B |
| `tools/verify_vectors.py` | SHA256 `d47f58922dd607bff6ff0364c7f366a97e556471ebb4e636ec58aabaf84261c6`，665 行，40313 B |

## 0. 三种获取方式（任选其一，都不需要 GitHub 可达）

| # | 方式 | 适用 | 说明 |
|---|---|---|---|
| A | **附件本文**（推荐） | 任意 | 本文件已自包含 δ 全部原文 + 复现入口，可直接上传/粘贴，不需联网。 |
| B | CDN 镜像取全量 | 能访问 jsDelivr / ghproxy | 见 §0.1，域名与 `raw.githubusercontent.com` 不同，可绕过该域被拦的情况。 |
| C | 全量合订本 | 需要整份规范 | `ajp1-v0.4.5-full-bundle.md`（W+M+T 合订，约 240KB），由同一脚本生成。 |

### 0.1 镜像地址（按提交固定，不随 master 漂移）

**按顺序试，前一条不通就换下一条**（不同网络的封锁点不一样；本机实测 `cdn.jsdelivr.net` 超时、`gcore.jsdelivr.net` 通）：

```
https://gcore.jsdelivr.net/gh/25283531/aging-device-open-protocol@0824768/wire/ajp1-wire-v0.4.5.md
https://cdn.jsdelivr.net/gh/25283531/aging-device-open-protocol@0824768/wire/ajp1-wire-v0.4.5.md
https://ghproxy.net/https://raw.githubusercontent.com/25283531/aging-device-open-protocol/0824768/wire/ajp1-wire-v0.4.5.md
```

把 `wire/ajp1-wire-v0.4.5.md` 换成 `protocol/ajp1-main-v0.3.6.md`、`tools/verify_vectors.py` 即得另两份。

**如果对方只能取 CDN、取不到 raw，也可以直接把本文当“一份文件”取走**（省得给三个链接）：

```
https://gcore.jsdelivr.net/gh/25283531/aging-device-open-protocol@0e9ead6/reviews/ajp1-v0.4.5-delta-pack.md
https://cdn.jsdelivr.net/gh/25283531/aging-device-open-protocol@0e9ead6/reviews/ajp1-v0.4.5-delta-pack.md
```

（该提交是加入本段之前的一版，δ 正文完全相同，只少这几行说明；本文自身不含源码全文，只含 δ 相关段落，需要全量请用上面三条。）

**三条注意，都会让你误判“文件被改坏了”**：

1. **用 `@<commit>` 而不是 `@master`**。CDN 对 `@master` 有缓存（最长 12 小时），会读到旧版；固定提交号可完全避免。
2. **CDN 返回的是 git blob（LF 换行）**，比仓库文件小，差值正好等于行数：wire 少 1123 B、main 少 728 B、tools 少 665 B。看到 `135328` 而不是 `136451` 属正常。
3. 因此 **CDN 副本的 SHA256 ≠ 上表的 SHA256**。上表是对仓库原始字节（CRLF）算的，用于和 `sha256sum` 对账；跨渠道比对请改用“大小 + 行数”或直接对内容特征，不要对 SHA。

## 1. 本次评审的范围声明（原文照抄请求中的 `CTX`）

```
SCOPE: DELTA v0.4.5 (only the items below; do not re-review unchanged text)
CTX:
+ W§7.2 mod p->mod n (n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551); V6 w0 unchanged (vectors already used n)
+ W§8.6 Rekey x4: no fixed 10-min retention (retain until first authenticated new-epoch downlink frame); old-key use limited to 2 purposes; trial-decrypt new->old both sides; persist (epoch_new,rekey_nonce,reply_seq) not RAM cache
+ W§4.1 boot-rollback: ACK vs 定向通知 split; notice rate-limit 1/5min/device, only on transition to REPAIRING
+ W§8.6+§13 CRL vs Rekey: triggers lifetime-only; §13 split by cause; DeviceKey leak NOT fixable by Rekey
+ M§4.1/§8.4/§8.5/§8.6/§11.4 single dictionary (wire §8.3 sole source; 9 fixes)
+ W§13 crl_body serialization (version||issuer||count||entries; sig covers crl_body only); issued_at dangling ref deleted
+ W§11.2 dedup cache key Truncate8(SHA256(message_id))+4B ts = 12B/entry (~36KB/3000); v0.4.4 60KB was wrong (message_id is 30B)
+ W§4.3 600-seq vs 64-bit window boundary (event-layer persistent dedup; L3 effectively permanent)
+ W§8.6 P1-1 option A: hub must Rekey within 24h of observing seq>=0xFFFFFF00 or boot>=0xFF00; hub must keep accepting normal event frames while waiting
+ V8/V9/V10 new vectors (Rekey self-heal, Class B pending_cmd 0x45 98B, downlink Relay)
+ V5 FIX: outer flags 0x0E->0x06 (Relay bit3=0 per frozen flags table; v0.4.1 legacy copy error; inner/key/Nonce unchanged, ct same, tag changed)
+ T: script now extracts published values from the .md itself (P1-5); run it: pip install cbor2 cryptography; python3 tools/verify_vectors.py
ASK: VOTE FREEZE? Y/N | P0[] P1[] | VEC V1..V10 OK/FAIL
RULE: reply in AJP1-LC/1; claim->locator; hex UPPER no spaces; lengths in B
```

## 1.1 CTX → 摘录 对照（按需跳读）

| CTX 条目 | 见本包 | 说明 |
|---|---|---|
| 1. W§7.2 `mod p`→`mod n` | §4 | 含对 v0.4.4 的自我更正句 |
| 2. W§8.6 Rekey ×4 | §7 | 第 2/3/6 条 + 触发 + 失败，全文 |
| 3. W§4.1 boot 回滚通知 | §5 | 定向通知、5 分钟限流、不开窗 |
| 4. W§8.6+§13 CRL vs Rekey | §7 + §10 | 触发只留寿命类；§13 按原因拆两行 |
| 5. M§4.1/§8.4/§8.5/§8.6/§11.4 单一字典 | §13 | 主协议侧三段原文（§8.4 是 §8.5 的上游，未单列） |
| 6. W§13 `crl_body` 线序化 | §10 | 含 `0xA3`/`0xA1` 与签名覆盖范围 |
| 7. W§11.2 去重缓存 12B/条 | §9 | 含两套预算并列的原句 |
| 8. W§4.3 600-seq 边界 | §6 | 含事件层持久化去重的分工 |
| 9. W§8.6 P1-1 方案 A（24h） | §7 + §6 | 阈值 `0xFFFFFF00` 的定义在 W§4.2，见本包 §6 |
| 10. V8/V9/V10 新向量 | §12 | 三组全文 + 断言 |
| 11. V5 flags `0x0E`→`0x06` | §2 + §11 | 权威是 §2 冻结表；§11 是改后的向量 |
| 12. T 脚本从 `.md` 抽值 | §14 | 含 3 步自检判据；脚本源码未附（见 §16） |

## 2. 摘录 1：帧头 `flags` 与逐帧冻结表（`SCOPE` 第 11 条 V5 的权威依据）

#### W §2 帧头 flags 定义 + 逐帧适用规则（冻结）

`wire/ajp1-wire-v0.4.5.md:28-47`（逐字摘录，未改动一个字符）

用途：判定 `V5 outer flags 0x0E → 0x06` 是否改对——Relay 行 bit3 是否为 0、bit4 是否按外层方向。

````markdown
| `flags` | 1B | bit0 电源（0=常电、1=休眠）；bit1–2 告警级（L0–L3）；bit3 需 ACK（1=需要）；bit4 方向（0=上行、1=下行）；bit5 预留（必须填 0）；bit6 经中继标志（1=本帧经中继投递，仅下行 Data/ACK 由音箱置位，见第 11 节；其余帧填 0）；bit7 预留（必须填 0） |
| `ttl` | 1B | 跳数，原始帧恒填 1；中继跳数由中继封装层记录（见第 11 节） |
| `peer_id` | 6B | **业务对端设备标识，见 2.1 节** |
| `boot` | 2B | 发送方 `boot_counter` 低 16 位（见第 4 节） |
| `seq` | 4B | 发送方序号，同一方向单调递增（见第 4 节） |
| `len` | 2B | 载荷字节数（不含帧头与 Tag） |

帧尾附 16 字节 AEAD 认证标签。**Nonce 不单独传输**：AEAD 的 12 字节 Nonce 由 `peer_id(6B) || boot(2B) || seq(4B)` 隐式拼接；整个 18 字节帧头作为 AAD（附加认证数据）参与认证。Pair_Finish 帧的 AAD 例外：AAD = 18 字节帧头 || 子类型字节（1B），见 7.2 节。

**`flags` 逐帧适用规则（冻结）**：`flags` 的 bit1–2（告警级）与 bit3（需 ACK）只对 Data/ACK 有业务含义，其他帧类型按固定值填，不得复用。**接收方对该帧类型不得置位的位必须拒绝该帧（不是忽略）**——bit5/bit7 非零一律拒收；bit6 只允许在音箱发出的下行 Data/ACK 上置 1（经中继标志），其他帧上的 bit6 非零一律拒收：

| 帧类型 | bit0 电源 | bit1–2 告警级 | bit3 需 ACK | bit4 方向 | bit5 预留 | bit6 经中继 | bit7 预留 |
|---|---|---|---|---|---|---|---|
| Beacon(0) | 0（音箱常电） | 00 | 0 | **0（固定值；方向位对 Beacon 不适用——帧类型与发送角色已确定方向，向量 3 的 flags 为 `0x00`）** | 0 | 0 | 0 |
| Discover(1) | 按设备实际供电 | 00 | 0 | 0（上行，固定） | 0 | 0 | 0 |
| Pair(2) | 按设备实际供电（音箱方向填 0） | 00 | 0 | 按发送方向 | 0 | 0 | 0 |
| Data(3) | 按设备实际供电 | 与 CBOR 顶层 `level` 完全一致（见 8.1 节） | 按需 | 按发送方向 | 0 | 下行由音箱按实际路径置位，上行填 0 | 0 |
| ACK(4) | 0（音箱常电） | 与被确认消息的 `level` 一致 | 0 | 1（下行，固定） | 0 | 由音箱按实际路径置位 | 0 |
| Probe(5) | 按设备实际供电 | 00 | 1 | 0（上行，固定） | 0 | 0 | 0 |
| Relay(6) | 按中继实际供电 | 与内层原始帧的 `level` 一致 | 0 | 按外层发送方向 | 0 | 0（经中继标志只出现在内层帧头，不出现在外层帧头） | 0 |
````

## 3. 摘录 2：HKDF Info（判定 Rekey 与 Nonce/boot 关系的前提）

#### W §3.2 HKDF-SHA256 派生（38B Info 全表）

`wire/ajp1-wire-v0.4.5.md:107-142`（逐字摘录，未改动一个字符）

````markdown
### 3.2 HKDF-SHA256 派生（完整定义）

- KDF：HKDF-SHA256（RFC 5869）。
- Salt：固定域分离值，ASCII `"AJP1-KDF-SALT-V1"`（16 字节）。
- Info（按顺序拼接，共 38 字节）：

```
protocol_id  (4B)  ASCII "AJP1"
version      (1B)  0x01
home_id      (16B) 首次建家时随机生成的 128 位家庭标识，持久化存储（不得直接用硬件身份派生）
hub_node_id  (6B)
dev_node_id  (6B)
direction    (1B)  0x00 = 上行，0x01 = 下行
boot         (2B)  帧头里的 boot（发送方 boot_counter 低 16 位）
key_epoch    (2B)  配对世代计数（见 3.3 节）
```

- Output：16 字节 AES-128 密钥。
- 上行：`SessionKey_Up = HKDF(DeviceKey, Salt, Info_up)`；下行：`SessionKey_Down = HKDF(DeviceKey, Salt, Info_down)`。方向标签彻底隔离上下行密钥。

### 3.3 `key_epoch`（配对世代计数）

- `key_epoch` 是配对世代计数，不随每包传输，只存在于配对记录与 HKDF Info 中。
- 初始配对为 0；每次成功重新配对 +1；双方（设备与音箱）各自存进配对记录。
- 它只在双方共同参与的握手里变化，永不出现“设备单方面改了、音箱不知道”的失步——v0.3.1 的隐式 `key_epoch` 漏洞即由此杜绝。
- `boot` 回绕（65535→0）时必须先完成重新配对（`key_epoch` +1）才能继续发送加密报文，禁止静默回绕（见第 4 节）。

### 3.4 AEAD 算法（冻结）

- **唯一必选算法：AES-128-GCM。** 不留“CCM 或 GCM 二选一”——跨厂商无法互通。GCM 的原生 96 位 Nonce 刚好对上 12 字节隐式 Nonce，ESP32-C3/S3 硬件 AES 加速 + mbedTLS 原生支持成熟。
- Nonce = `peer_id(6B) || boot(2B) || seq(4B)`；AAD = 18 字节帧头；Tag 16 字节。

### 3.5 Ed25519 依赖（必须写明）

- ESP-IDF 内置 mbedTLS 默认不含 Ed25519。参考实现须引入 `libsodium` 或轻量 `Monocypher` / `TweetNaCl`；C3/S3 上只需几 KB Flash。开发者不得在 mbedTLS 菜单里找 Ed25519。
- 音箱身份密钥对（Ed25519）由网络根密钥派生，公钥在配对时交给设备（见第 7 节）；设备用它验证信标签名（见第 5 节）与握手消息。
````

## 4. 摘录 3：`SCOPE` 第 1 条 —— `mod p` → `mod n`（W §7.2）

#### W §7.2 口令派生与取模（含对 v0.4.4 的自我更正）

`wire/ajp1-wire-v0.4.5.md:362-362`（逐字摘录，未改动一个字符）

````markdown
- 口令：4 位 ASCII 数字；口令到 `w0`/`w1` 的派生按 RFC 9383 §3.2 推荐方法冻结：`w0s || w1s = PBKDF2-HMAC-SHA256(len(pw) || pw || len(A) || A || len(B) || B)`，其中长度为 8 字节小端，`A` = 设备链路 MAC（6B）、`B` = `hub_node_id`（6B）；PBKDF2 盐值固定为 ASCII `"AJP1-SPAKE2-SALT-V1"`，迭代 4096 次，输出 80 字节（前 40 字节为 `w0s`，后 40 字节为 `w1s`）；`w0s`/`w1s` 转整数时**用大端解释**（与 RFC 9383 的 OS2IP 一致），再对 P-256 群阶 `n` 取模：`w0 = int_be(w0s) mod n`，`w1 = int_be(w1s) mod n`，其中 `n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`（注意：不是域素数 `p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF`；本节下文的 `P` 是生成元，与 `p`/`n` 均无关；RFC 9383 把群的阶记作 `p`，本规范不沿用该记号，以免与通行密码库命名冲突——v0.4.4 写 `mod p` 是错的，向量 6 本来就是按 `n` 算的，见 DeepSeek v0.4.4 评审 P0-1）。注：RFC 9383 推荐的 scrypt(32768,8,1) 需约 32MB 内存，在 ESP32-C3 上不可行；v1 冻结 PBKDF2-HMAC-SHA256（mbedTLS 原生支持，C3 可跑）。4 位短码的安全边界不在 PBKDF 工作因子上，而在 PAKE 抗离线猜测 + 在线限速（连续失败 3 次锁定）+ 物理授权流程上。
````

## 5. 摘录 4：`SCOPE` 第 3 条 —— boot 回滚的「定向通知」（W §4.1）

#### W §4.1 boot 回滚触发性恢复（定向通知 + 限流 + 不开窗）

`wire/ajp1-wire-v0.4.5.md:155-155`（逐字摘录，未改动一个字符）

````markdown
**`boot` 回滚触发性恢复（v0.4.4，`0x08` 之后的路必须写出来）**：音箱检测到已配对设备的 `boot` 倒退时，（1）用当前 `key_epoch` 与音箱当前 `hub_boot` 派生的 `SessionKey_Down` 加密发送一条**定向通知**（不是正常 ACK 流程的回执：`delivery_status = REJECTED`、错误码 `0x08`、`ack_seq`/`ack_boot` 指向被拒帧），设备解密后进入 REPAIRING 状态等待重配对——**被拒绝消息的设备 `boot` 只进通知载荷的 `ack_boot` 字段，不参与下行 ACK 的会话密钥派生**（§3.2 已定：HKDF Info 里的 `boot` 是发送方帧头的 `boot`，下行 ACK 的发送方是音箱；不得用被拒帧里的 `boot` 派生密钥给攻击者回声）；**该定向通知每设备每 5 分钟最多 1 条；同一 `node_id` 连续被拒的帧不再逐条通知，只在状态从正常转为 REPAIRING 时发一次**（`boot` 在明文帧头里，未认证输入不得无节制地逼出加密下行帧并消耗 `hub_seq`）；通知发送失败不重试（下一帧被拒时再发），不因此开窗、不因此改变任何持久化状态；（2）上送 `device_needs_repair` 事件（事件 32）给家属，但**同一 `node_id` 每小时最多 1 条**，事件里必须带 `observed_boot`（观测到的倒退 boot 值），供家属/运维分辨是真故障还是空口注入；（3）**不得自动开配对窗口**——配对窗口只由物理动作打开（设备侧按键或音箱侧按键），不得由收到某一帧而打开（v0.4.3 的“自动开 5 分钟定向窗口”已删除：未认证帧头就能触发窗口 + 上送告警，是同一类“未认证输入驱动安全状态机”的缺陷；且 L2 本来就要求设备侧按键，自动开窗省不掉任何一次人到场，纯负收益）。被判回滚的帧本身**不按正常 ACK 流程回执**（不因它置 `flags.bit3` 而触发确认、不计入投递重传），而是按第 (1) 项单独发一条**定向通知**。
````

## 6. 摘录 5：`SCOPE` 第 8/9 条 —— `seq` 阈值与 600-seq 边界（W §4.2 + §4.3）

#### W §4.2 seq（`0xFFFFFF00` 阈值的定义处）

`wire/ajp1-wire-v0.4.5.md:174-179`（逐字摘录，未改动一个字符）

````markdown
### 4.2 `seq`（序号）

- 32 位，同一台设备、同一方向一个计数空间；**ESP-NOW 与 BLE 共用**，不得让两种传输各自从零开始计数。同一 `boot`、同一方向、同一会话密钥下，Data、Probe、ACK、Relay 等加密帧必须共用对应的序号空间（上行用设备的序号空间，下行用音箱的序号空间；Relay 外层帧用**发送方**的序号空间——上行中继用中继自己的，下行中继用音箱的，见第 11 节）；Beacon 使用独立的签名序号空间（`beacon_seq`，见第 5 节）。**音箱下行 `seq` 在同一 `hub_boot` 内跨 Rekey 永不重置**（只有 `hub_boot` 变化才能归零）；`correlation`（键 20）据此在 Rekey 前后保持唯一，不得用“Rekey 后下行 seq 从 0 开始”制造撞号。
- 每个新的 `boot` 世代 `seq` 从 0 开始；Deep Sleep 期间保持同一个 `boot` 与 `seq` 计数空间。
- 达到上限前（`seq ≥ 0xFFFFFF00`）必须先执行 Rekey（第 8.6 节命令 `0x45`，在新 `key_epoch` 下重置 `seq`）或重新配对；禁止静默回绕。**Rekey 优先**（无需物理接触）；Rekey 失败时回落重新配对；已到必须换钥边界仍未换钥成功的，设备进安全故障状态，不得继续用旧密钥发送。v0.4.2 删除的“密钥更新握手”由本版的 Rekey 机制正式取代，`seq` 达到阈值后不再只有“重新配对”一条路。
- 同一消息重传必须复用完全相同的密文和认证标签；不得用相同 Nonce 加密修改后的报文。
````

#### W §4.3 重放保护（含 600 条容忍与 64 位窗口的边界）

`wire/ajp1-wire-v0.4.5.md:181-187`（逐字摘录，未改动一个字符）

````markdown
### 4.3 重放保护

- **统一采用“最高已接受序号 + 64 位滑动窗口位图 + 持久化重放状态”**：接受 `seq` 在 `(highest - 64, highest]` 区间内且未在位图中出现过的帧；`seq > highest` 时更新 `highest` 并前移窗口；`seq ≤ highest - 64`（超出窗口）直接丢弃并计数；窗口内重复的 `seq` 直接丢弃（幂等）。**重放状态的作用域是 `(node_id, key_epoch, boot, direction)`**——不同 `boot` 世代不得共用同一个滑动窗口；新 `boot` 的首次有效消息建立新窗口，旧 `boot` 的消息一律拒绝。`highest` 持久化到 NVS，重启后不倒退。**重启后 600 条容忍与 64 位窗口的边界（v0.4.5）**：64 位位图只能记录 64 个序号的重复状态，重启后多容忍的 600 条（`highest − 600` 下限）**不能只靠 64 位窗口**，必须由事件层 `message_id` 持久化去重记录承担：音箱侧由网关统一数据库承担 `event_id` 持久化去重（至少保留 300 秒，与 §11.2 同口径）；设备侧执行下行命令时必须持久化已执行的命令 `message_id`，去重期至少 300 秒；ACK、Probe、Relay 外层等非事件帧不进事件去重，只按本节的帧级重放窗口处理；去重记录保留期满后，L3 事件仍按 `event_uid` 查库去重（库里有则当重复丢弃，即 L3 实际上永久去重，库满时拒绝新写入并上报告警，不得静默覆盖）；存储空间达到上限时，L3 事件的去重记录**不得淘汰**，先淘汰 L0/L1，满到 L3 也放不下时拒绝新配对并上报告警。不得简单丢弃所有小于上次序号的消息（无线可能乱序、重传、延迟）。音箱与设备双方都要维护重放窗口。
- **持久化频率（写死，唯一口径：时间）**：`highest` **每 60 秒落盘一次**，关机/进深睡前强制落盘；重启后窗口下限取“持久化 `highest` − max(63, 60 秒内可能到达的条数)”——雷达满速 10 包/秒时 60 秒可达 600 条，下限即 `highest − 600`，多容忍的条数由事件层 `message_id` 幂等去重挡一次。v0.4.3 的“每累计前进 32 条或每 60 秒（先到者）”已废止：10 包/秒时 32 条口径每 3.2 秒就触发一次，每天 27,000 次写入，60 秒口径永远不生效，仍比按分钟落盘（1,440 次/天）高一个数量级。按包落盘会磨穿 Flash（雷达 10 包/秒 = 每天 86.4 万次写入，ESP32 NVS 单扇区约 10 万次擦写寿命，数小时磨穿）；完全不持久化则重启后窗口回退、旧跌倒包可重放——两者都不允许。
- **Pair 帧不进入数据重放窗口**：M3/M4 的帧头恰是 `boot=0x0000`、`seq=0/1`，与设备 `boot=0` 世代的数据窗口作用域键重叠；一个统一处理的实现会把 M3 当成该窗口的第一条消息，把 `highest` 抬到 0，之后设备该世代的第一条 Data（`seq=0`）会被判重放丢弃。Pair 帧的防重放由 `K_handshake` 每次握手全新（临时密钥 + transcript 绑定）承担；`boot=0`/`seq=0..1` 仅用于构造 Nonce，不参与任何计数空间。
- **事件层去重统一用完整 14B `event_id`**：`(node_id, key_epoch, boot, seq)`。v0.4.3 的 `(node_id, boot, seq)` 三字段写法已废止——Rekey 后 `key_epoch` 增加、新窗口 `seq` 从 0 开始，同一设备同一 `boot` 世代内新旧 epoch 会出现相同的 `(node_id, boot, seq)`，三字段去重会把新 epoch 的合法事件当成旧事件丢弃。
- 帧头里的 `boot` 与 `seq` 永远代表**当前发送方**的计数；上下行会话密钥独立（见 3.2 节），音箱重启与设备重启互不影响。
````

## 7. 摘录 6：`SCOPE` 第 2/4/9 条 —— Rekey 与 CRL/Rekey 互斥（W §8.6 全文）

#### W §8.6 下行命令 Registry + Rekey（含 24h 阈值、双钥试解、持久化三元组）

`wire/ajp1-wire-v0.4.5.md:597-642`（逐字摘录，未改动一个字符）

````markdown
### 8.6 下行命令 Registry（v0.4.3 新增）

v0.4.2 之前，下行命令没有注册表：§8.3 的“每个事件允许的字段”是**上报**字段表，没有一处定义“下行命令”的字段集与必填性；§9 的 `pending_cmd` 只写“内嵌 CBOR 命令”，没有可依据的 schema。后果具体到产品：**灯不能被调到 20%**——而“夜里起夜，灯开到两成”是这个协议最重要的使用场景之一；同时 Class B 的捎带命令（`remind` 闪灯蜂鸣）也没有可依据的 schema。

下行命令与上报事件共用顶层键 `{0: type, 1: event, 2: data, 3: level}`，`event` 取命令区段（0x40–0x46，另开区段，避免与上报事件枚举 0–32 冲突）；`data` 的键与 §8.3 同一键空间（键 26–28 为 Rekey 专用，见下）。**命令区段是双向共用区段**：`dir=1` 时为下行命令；`dir=0` 时仅允许 `0x45`（Rekey 回复，见 Rekey 小节），其余命令在上行方向非法，收到即整包丢弃并计数。

| 码 | 命令 | `data`（键见 8.3 节） | 必填 |
|---|---|---|---|
| `0x40` | `light_set` | `{10: state (0/1), 11: bri 0–100}` | `state`；`bri` 可选（缺省为保持当前亮度） |
| `0x41` | `remind` | `{3: slot, 4: mode 0–2}` | 两者 |
| `0x42` | `sos_confirm` | 无 | — |
| `0x43` | `cancel` | `{24: event_id (14B), 25: cancel_reason}` | 两者 |
| `0x44` | `device_query` | 无 | — |
| `0x45` | `rekey` | 见本节 Rekey 小节 | 见下 |
| `0x46` | `switch_set` | `{10: state (0/1)}` | `state`（开关命令，主协议称开关可接受 `on`/`off`；线级禁止命令侧复用上报枚举 5/6，见 8.2 节） |

设备执行命令后回 `command_result`（事件 27），`correlation`（键 20）填 6 字节字节串（见第 9 节）。`pending_cmd`（第 9 节）内嵌的 CBOR 命令按本表编码。

#### Rekey（命令 `0x45`，v0.4.3 新增，批量换钥）

**为什么需要**：`key_epoch` 被放进 HKDF Info（v0.4.1 的正确设计），代价就是换钥只能通过配对；而配对在这个协议里是**必须人到场**的动作。等于把“密钥生命周期管理”绑死在“物理接触”上。批次泄漏、`boot` 回绕、`seq` 耗尽三条路都指向同一个缺失原语：一个家 8–15 台设备，老人家里没人会逐台按键重配对。v0.4.2 删了未定义的“密钥更新握手”后只剩重配对一条路，本版用 Rekey 把它补上——**约 15 行规范文字，替代“全屋逐台人工重配对”**。

```
hub → dev（下行 Data，event=0x45，旧 SessionKey_Down 加密，旧 seq）：
  data = {26: epoch_new (2B), 27: rekey_nonce (16B), 28: hmac (16B)}
  hmac = Truncate16(HMAC-SHA256(SessionKey_Down_旧, "rk" || epoch_new || rekey_nonce))

dev → hub（上行 Data，event=0x45，新 SessionKey_Up 加密，seq 从 0 开始）：
  data = {26: epoch_new (2B), 28: hmac (16B)}
  hmac = Truncate16(HMAC-SHA256(SessionKey_Up_新, "rk-ok" || epoch_new || rekey_nonce))
```

- **新会话密钥的派生（写死，选方案 A）**：按 §3.2 派生，只把 `key_epoch` 换成 `epoch_new`；Info 保持 38 字节不变；`rekey_nonce` **不进 Info**，其新鲜性由两条 Rekey 消息的 HMAC16 绑定。备选方案“把 nonce 拼进 Info”已否决——保持 §3.2 的 38 字节 Info 冻结。`epoch_new` 必须大于当前 `key_epoch`（单调递增，`0xFFFF` 耗尽时走恢复出厂重配，见 4.1 节）。
- **Rekey 不改变 `DeviceKey` 本体**（否则要重写双槽，得不偿失）；只更新双槽中的 `key_epoch` 字段，与新会话密钥同一次原子提交。`home_id`、`node_id` 不变。
- **Nonce 用旧密钥 + 旧 seq（先发后换）**：请求帧用旧密钥加密（旧 `seq` 继续）；设备验证 HMAC 后切换 `key_epoch` 并持久化，从下一条帧起用新会话密钥，`seq` 从 0 开始（新 `key_epoch` 下的新窗口）；回复帧用新会话密钥加密（新 `seq=0`）。避免“用新密钥发第一条帧”的鸡生蛋。
- **两阶段提交与旧 epoch 保留（v0.4.4，丢包恢复写死）**：Rekey 是“先换钥、后确认”的两阶段事务，任何一方在确认前重启或丢包都不能失步：
  1. **音箱发钥前先持久化待换钥事务**（`node_id`、`epoch_new`、同一 `rekey_nonce`、状态 `REKEY_PENDING`）；事务丢失即等于没发过请求——音箱重启后按持久化事务继续退避重发，不得静默丢弃未完成事务。
  2. **设备收到有效请求后原子提交**：切换 `key_epoch` 并持久化，同时**保留旧 `epoch` 的会话密钥 + 重放窗口水位；旧 `epoch` 的恢复能力保留到第一条通过认证的新 `epoch` 下行帧到达为止，不设固定分钟数**（v0.4.4 的“保留期 ≥10 分钟”已删除：它与音箱 1/5/15/30/60 分钟退避表数学上冲突，15 分钟那跳重发时设备可能已经删了旧钥）；保留期内旧钥的用途**仅限两件**：(i) 解密音箱重发的 Rekey 请求；(ii) 在 `peer_epoch < 本地 epoch` 时按第 6 条重发一次 Rekey 回复。**除这两件外，不得用旧钥发送任何上行帧**（业务 Data 一律用新钥）。
  3. **重发必须沿用同一 `rekey_nonce`**；设备对同一 `epoch_new` 的重复请求**重传第一次回复的密文**（不重新计算、不递增 `seq`）；**设备不得依赖 RAM 中的密文缓存：必须持久化 `(epoch_new, rekey_nonce, reply_seq)` 三元组，重发时按同明文、同钥、同 Nonce 重新计算，持久化成功则必然得到逐字节相同的外层帧；写 NVS 与 `key_epoch` 提交必须原子（同一事务）**——缓存是 RAM，设备切换后断电重启即清空，§15.8“设备切换后断电”行要求的可执行路径只能是持久化三元组。被否决的备选方案——“重发换新 nonce + 回复 `seq` 递增”——要求设备在旧/新两个计数空间里同时记账，任一实现漏记一次递增就会 Nonce 重用；固定 nonce + 持久化三元组在密码学上自洽（同一明文 + 同一密钥 + 同一 Nonce = 同一密文），且不新增状态。
  4. **确认闭环**：音箱收到回复、验 HMAC 通过后才把该设备记为新 `epoch`；收到回复前**不得把新 `epoch` 用于业务帧、不得丢弃旧 `epoch` 的恢复能力**。设备收到第一条用新 `epoch` 加密的下行帧（或 ACK 里 `peer_epoch` 等于新 `epoch`）后，删除旧 `epoch` 密钥，进入 `NEW_COMMITTED`。
  5. **Class B 路径**：音箱把 `0x45` 放进 ACK 的 `pending_cmd` 下发；设备收到后按上条回复，同时置 `flags.bit3=1` 请求 ACK；音箱用新 `SessionKey_Down` 回 ACK 闭环。
  6. **失步自愈（`peer_epoch`，见第 9 节）**：设备每次收到 ACK 都读 `peer_epoch`。`peer_epoch < 本地 epoch` 时，设备用旧 `SessionKey_Up` 把同一份 Rekey 回复 CBOR 再发一次（`flags.bit3=1` 请求 ACK，`seq` 沿用保留的旧 epoch 计数空间继续递增，不重置、不复用）；**保留期内所有下行帧按新钥 → 旧钥顺序试解，第一把解开的即为该帧的 `epoch`，两把都解不开按 §4.3 丢弃计数**（设备无从判断一条解不开的帧是不是“用新 `epoch` 加密的”，只能靠试解；“收到第一条用新 `epoch` 加密的下行帧”在实现上就是“新钥试解成功的那一帧”）；音箱在 `REKEY_PENDING` 期间对上行帧同样按**新 `epoch_new` → 旧 `epoch`** 顺序试解，用旧钥解密后读到 `epoch_new`，派生新会话密钥并验 HMAC，通过即收敛，随后用新 `SessionKey_Down` 回 ACK。`peer_epoch > 本地 epoch` 时设备进 REPAIRING，等待重新配对。
  状态机（设备侧）：`OLD_ACTIVE` →（收到有效请求，原子提交）→ `REKEY_PENDING` →（收到新 epoch 下行帧或 `peer_epoch` 确认）→ `NEW_COMMITTED`；音箱侧：`REKEY_IDLE` →（持久化事务后发请求）→ `REKEY_PENDING` →（收到有效回复）→ `REKEY_CONFIRMED`。超时退避 1 / 5 / 15 / 30 / 60 分钟（与配对失败退避同表）。
- **触发**：由音箱单方面发起（设备侧不得发起），用于 `seq` 耗尽复位、`hub_boot` 回绕、设备 `boot` 回绕前的预防性换钥，以及**同批次有风险但 CRL 未命中时的预防性换钥**。**触发只留寿命类**：密钥没泄漏、只是寿命到了，Rekey 正好对症。**CRL 命中不在触发之列**（见 §13：命中即停用 `DeviceKey` 抹除配对，与 Rekey 互斥）；**`DeviceKey` 泄漏不在 Rekey 的能力范围内，不得用递增 `key_epoch` 代替重新配对**（Rekey 不改变 `DeviceKey` 本体，攻击者按公开 HKDF 规则自己就能算出新 `epoch` 的会话密钥）。**阈值与责任方（v0.4.5，P1-1 方案 A）**：音箱在观测到某设备 `seq ≥ 0xFFFFFF00` 或帧头 `boot ≥ 0xFF00` 时，**必须在 24 小时内**对该设备发起 Rekey（音箱看得见每个上行帧的 `seq` 与 `boot`，这条可执行）；**音箱侧不得因等待 Rekey 而停止接受该设备的正常事件帧**。
- **失败**：Rekey 失败（超时/验签失败）时旧 `epoch` 继续可用，不销毁；已到必须换钥边界（`boot` 回绕/`seq` 耗尽）仍未换钥成功的，设备进安全故障状态，不得继续用旧密钥发送（见 4.1 节）。
- 完整测试向量见第 15 节向量 7。
````

## 8. 摘录 7：ACK 载荷与错误码表（判定 `peer_epoch`、`ack_boot`、`0x08` 的载体）

#### W §9 ACK 载荷 / peer_epoch 使用规则 / 全局错误码表

`wire/ajp1-wire-v0.4.5.md:644-696`（逐字摘录，未改动一个字符）

````markdown
## 9. 确认帧（ACK，type 4）与全局错误码表

- ACK 是加密帧（`SessionKey_Down`，`peer_id` = 目标设备 `node_id`），不是明文回执。**ACK 恒为下行**；设备对下行 Data 的确认一律用 Data + `command_result`（事件 27），不上行 ACK（见 2.1 节）。
- 载荷（定长二进制 + 可选 CBOR）：

| 字段 | 长度 | 说明 |
|---|---|---|
| `ack_seq` | 4B | 被确认消息的 `seq` |
| `ack_boot` | 2B | 被确认消息的 `boot`（与 `ack_seq` 一起唯一标识一条消息；无它则延迟的 ACK 会与重启后重用的 `seq` 撞车） |
| `delivery_status` | 1B | 0=RECEIVED（已接收）、1=STORED（已持久化）、2=REJECTED（拒绝，见错误码） |
| `error_code` | 1B | `REJECTED` 时必填；非 `REJECTED` 时填 `0x00` |
| `peer_epoch` | 2B | **v0.4.4 新增**：音箱记录的、对端设备当前 `key_epoch`（即音箱以为设备在哪个 epoch；见 8.6 节 Rekey） |
| `new_channel` | 1B | 0=信道不变；否则为音箱要求切换的 Wi-Fi 信道 |
| `pending_cmd_len` | 1B | 捎带命令长度（0=无） |
| `pending_cmd` | 变长 | 内嵌 CBOR 命令（按 8.6 节下行命令 Registry 编码，给 Class B 捎带用） |

- 停止重传条件：L3 事件收到 `STORED` 才停；L2/L1/L0 事件收到 `RECEIVED` 即停。`REJECTED` 必须带错误码，设备收到后按错误码处理（重发无意义时停发并本地报警）。
- `correlation`（键 20）的来源：**承载该命令的那一帧的帧头**——ACK 捎带时填该 ACK 帧头的 `hub_boot` 2B + `hub_seq` 4B；独立下行 Data 命令（`0x40`/`0x41`/`0x43`/`0x44`/`0x45`）时填该 Data 帧自己的 `hub_boot` + `hub_seq`。音箱按 `node_id` + 该 6 字节关联到下发的命令。只用 4 字节 `hub_seq` 会在音箱重启（`hub_boot` 变化）后与旧未完成命令的 `seq` 碰撞，v0.4.1 的整数 `correlation` 定义按此修正。
- **ACK 帧头 `level` 与捎带命令内部 `level` 的关系**：ACK 帧头的告警级位只代表**被确认消息**的等级；捎带 `pending_cmd` 内部 CBOR 的顶层 `level` 是该命令自己的等级，两者独立——接收方不得要求两者一致，不得因两者不同而丢弃命令。
- **`peer_epoch` 的使用规则（v0.4.4）**：音箱在 ACK 里向设备宣告“音箱以为设备在哪个 `epoch`”，设备据此自检，不作他用。`peer_epoch == 本地 epoch` 为正常；`peer_epoch < 本地 epoch` 时按 8.6 节 Rekey 小节第 6 条重发回复自愈；`peer_epoch > 本地 epoch` 时设备进 REPAIRING，等待重新配对。固定部分由此从 10 字节变为 12 字节，`pending_cmd` 上限直连 203B / 中继 169B（向量 2 已重算）。

**捎带命令（`pending_cmd`）的长度与传输规则（按 MTU 推导，写死）**：

| 场景 | `pending_cmd` 最大长度 | 推导 |
|---|---|---|
| 直连 ACK | **203 字节** | 250 − 18（帧头）− 16（Tag）− 12（ACK 固定部分，v0.4.4 含 `peer_epoch` 2B）− 1（`pending_cmd_len`） |
| 经中继的 ACK（内层） | **169 字节** | 216 − 18 − 16 − 12 − 1 |

- `pending_cmd_len = 0` 时无 `pending_cmd` 字节；多条待发命令时音箱一次只捎带一条（优先级最高者先发），Class B 逐条用 `command_result` 确认后音箱再发下一条。
- `new_channel` 只适用于 ESP-NOW/Wi-Fi 信道切换；**BLE 设备收到 `new_channel` 时必须忽略**，不得把它解释为 BLE 广播信道变更。

**全局错误码表（配对与投递共用，v0.4.4 补 `0x0F` 与适用载体）**：

| 码 | 含义 | 适用载体 |
|---|---|---|
| `0x00` | 成功 | 两者 |
| `0x01` | 证书无效 | Pair_Error |
| `0x02` | SPAKE2+ 失败 | Pair_Error |
| `0x03` | 配对窗口关闭 | Pair_Error |
| `0x04` | 不支持的协议版本 | Pair_Error |
| `0x05` | 限流锁定 | Pair_Error |
| `0x06` | 内部错误 | 两者 |
| `0x07` | 设备已被吊销 | 两者 |
| `0x08` | BOOT_ROLLBACK_OR_EXHAUSTED | 两者 |
| `0x09` | REPLAY_DETECTED | 两者 |
| `0x0A` | 未知设备 | 两者 |
| `0x0B` | 认证失败 | 两者 |
| `0x0C` | 格式错误 | 两者 |
| `0x0D` | 命令已过期 | 两者 |
| `0x0E` | 队列已满 | 两者 |
| `0x0F` | 配对级别不被音箱策略接受（见 7.1 节） | Pair_Error |

注：`0x0F` **仅配对阶段使用**，投递阶段（ACK 的 `error_code`）收到 `0x0F` 时按 `0x0C` 处理。
````

## 9. 摘录 8：`SCOPE` 第 7 条 —— 去重缓存预算（W §11.2）

#### W §11.2 外层认证与防重放（去重键 12B/条 + 36KB）

`wire/ajp1-wire-v0.4.5.md:720-745`（逐字摘录，未改动一个字符）

````markdown
### 11.2 外层认证与防重放（统一规则）

**重放保护统一采用“最高已接受序号 + 滑动窗口位图 + 持久化重放状态”**，不得同时用“外层 seq 单调递增”和“允许乱序”两套矛盾规则：

- 窗口宽度 64：接受 `seq` 在 `(highest - 64, highest]` 区间内且未在位图中出现过的帧；`seq > highest` 时更新 `highest` 并前移窗口；`seq ≤ highest - 64`（超出窗口）直接丢弃并计数；窗口内重复的 `seq` 直接丢弃（幂等）。
- 设备重启后的恢复：中继与音箱各自把 `highest` 持久化到 NVS；重启后从 NVS 恢复，`highest` 不倒退。
- **中继重放状态的作用域是 `(relay_node_id, key_epoch, relay_boot, direction)`**——不同 `boot` 世代不得共用同一个滑动窗口；中继重启、`seq` 从 0 重新开始后，旧窗口不得拒绝全部新消息；新 `boot` 的首次有效消息建立新窗口，旧 `boot` 的延迟消息一律拒绝。`highest` 持久化失败时，中继进入安全故障状态，不转发加密帧。
- 多个中继重复转发时的去重：音箱与中继按 `message_id`（`home_id` + `node_id` + `key_epoch` + `boot` + `seq`）缓存最近转发过的消息，**按 `message_id` 保留 ≥300 秒（规范性要求，不是建议值**——L3 重发窗口 3–5 分钟，短于 300 秒的窗口会把 60 秒后的跌倒包副本当成新事件处理）；实现若用固定条数缓存，必须满足 **条数 ≥ 峰值速率 × 300 秒**（雷达满速 10 包/秒即 ≥3000 条）；缓存键用 `Truncate8(SHA256(message_id))`(8B) + 4B 时间戳 = **12B/条，3000 条约 36KB**（v0.4.4 的“约 60KB，按每条 20 字节估算”算错了：`message_id` 本身就是 `home_id(16) + node_id(6) + key_epoch(2) + boot(2) + seq(4) = 30B`，加时间戳/链表指针至少 34B/条，3000 条约 100KB；C3 的 SRAM 只有 400KB，100KB 的单表预算不能含糊），缓存满时按时间淘汰最旧条目，**不得按 FIFO 直接覆盖未过期的条目**；重复的直接丢弃；`key_epoch` 必须进缓存键，避免重新配对后旧消息与新消息标识冲突。去重缓存失效后，命令不得重复执行（执行端按 `message_id` 幂等去重）——事件层 `message_id` 幂等是最后一道防线，不依赖缓存窗口。
- 中继节点被吊销后的处理：音箱从中继表删除该中继并清理其去重缓存；其设备密钥已被吊销，外层 AEAD 必然验签失败，转发包直接丢弃。

外层认证 8 项：

1. 中继设备身份：外层 `peer_id`（中继 `node_id`）。
2. 中继自己的消息序号：外层 `seq`（按本节窗口规则校验）。
3. 中继时间/有效期：音箱按中继维护上次见到时间与外层 `seq`；长时间无更新 → 拒绝。
4. 原始帧完整内容的认证覆盖范围：外层 AEAD 覆盖**整个内层原始帧字节**。
5. 中继封装的 Nonce：`relay_node_id || relay_boot || relay_seq`（12 字节，配中继的会话密钥）。
6. 外层重放窗口：见本节统一规则。
7. 多个中继重复转发时的去重：见本节统一规则。
8. 中继节点被吊销后的处理：见本节统一规则。

**v1 中继实现规则（三条）**：

- v1 只支持 **1 跳**；外层 Relay 帧头 `ttl` 恒填 `1`；任何中继收到 `ver_type == 6`（type=6）的帧必须丢弃，禁止二次中继。
- 中继在去重缓存中顺手记下 `(dev_node_id -> source_transport)`，收到音箱发来的下行 Relay 帧时就知道拆封后该往 BLE 还是 ESP-NOW 广播。
- **ACK 归属**：外层 ACK 由中继消费、内层 ACK 由设备消费；需 ACK 只对内层有意义，外层 `flags.bit3` 恒 0。**经中继标志**：音箱在经中继投递的下行 Data/ACK **内层**帧头置 `flags.bit6=1`（见第 2 节）；设备收到 `bit6=1` 的下行帧时把 Class B 接收窗延长（建议 ≥500ms，待实测确认），以覆盖多绕一跳的时延。`bit6` 只由音箱在内层帧头置位，中继不得改写内层帧头；外层 Relay 帧头的 `bit6` 恒 0。
````

## 10. 摘录 9：`SCOPE` 第 6 条 —— CRL 线序化（W §13 全文）

#### W §13 吊销（CRL 格式 + crl_body 线序化 + 按原因拆分处置）

`wire/ajp1-wire-v0.4.5.md:788-804`（逐字摘录，未改动一个字符）

````markdown
## 13. 吊销

- **家庭本地吊销**（设备丢失、损坏、换新）：用户对音箱说“删除设备”或在管理页删除 → 音箱直接从本地配对表抹掉该设备的 `DeviceKey` 并持久化，秒级彻底拉黑，无需联网或升级固件。
- **全局证书吊销**（某批次商用设备私钥泄露）：通过音箱固件更新同步 CRL，拒绝该批次新配对；**音箱可以独立更新本地 CRL（不依赖固件更新），CRL 更新后立即检查现有已配对设备的证书状态，命中者当场吊销**——不得把吊销完全绑定到设备下次固件更新（私钥已泄露时等下次更新会留出过长的风险窗口）。命中 CRL 的已配对设备按原因拆两行：**身份/证书被吊销** → 立即停用其 `DeviceKey`、从配对表抹除、上送 `device_revoked` 事件（事件 30），恢复只能重配对（需人到场，身份已不可信，换钥换不掉身份）；**仅预防性换钥**（CRL 未命中，只是同批次有风险）→ 用 Rekey（见 §8.6），不动 `DeviceKey`。
- **CRL 格式（冻结）**：

| 字段 | 长度 | 说明 |
|---|---|---|
| `crl_version` | 4B | 单调递增的 CRL 版本号（**新鲜度的唯一依据**；本表没有 `issued_at` 字段，不得用时间判断 CRL 新旧） |
| `issuer_key_id` | 4B | 发行方 Root CA 标识 = `SHA256(Root CA 公钥)` 前 4 字节（与 7.1 节同一规则） |
| `revoked_entries` | 变长 | 吊销条目列表，每项为以下两种形式之一（CBOR map）：**段吊销** `{0: model_id (4B), 1: serial_from (8B), 2: serial_to (8B)}`（某批次私钥泄露时按型号 + 序列号段吊销）；**单台吊销** `{3: pubkey_sha256_16B}`（单台丢失时按设备公钥 SHA256 前 16 字节吊销；v0.4.4：8B 截断的 64 位指纹在批量吊销场景下误吊销风险不可接受，改为 128 位）。两种形式的键不一样，只定义一种就有一半场景做不了——v0.4.2 只有“每项 8B 序列号”一种形式，批次泄漏时要逐台列序列号，单台丢失时又没有公钥键 |
| `signature` | 64B | Root CA 对以上全部字段的 Ed25519 签名 |

  **CRL 线序化（冻结，v0.4.5）**：`crl_body = crl_version(4B) || issuer_key_id(4B) || entry_count(2B) || entry[0] || … || entry[count-1]`；段吊销条目 = `0xA3 || {0: model_id(4B), 1: serial_from(8B), 2: serial_to(8B)}`，单台吊销条目 = `0xA1 || {3: pubkey_sha256_16B(16B)}`；`signature = Ed25519_Sign(ca_key, crl_body)`，**只覆盖 `crl_body`，不含 `signature` 自身**。同一份 CRL 在所有厂商的音箱上必须验出同一结果，线序不定则签名输入不定。

  CRL 更新时验证签名与 `issuer_key_id`，且 `crl_version` 必须大于本地已存版本（持久化防回滚），否则拒绝更新。音箱离线时无法获取新 CRL，只能用本地已存版本继续校验；离线期间新配对仍按本地 CRL 校验，已吊销的证书在离线时如未被 CRL 覆盖，风险由“本地吊销秒级拉黑”兜底。
- 中继被吊销后的处理见第 11.2 节。
````

## 11. 摘录 10：`SCOPE` 第 11 条 —— 向量 5 的 flags 修正

#### W §15.5 向量 5（1 跳 Relay，外层 flags 改为 0x06）

`wire/ajp1-wire-v0.4.5.md:927-937`（逐字摘录，未改动一个字符）

````markdown
### 15.5 向量 5：1 跳 Relay 封装帧

公共输入（本向量专用）：中继 DeviceKey `33..33`、中继 node_id `246F28ABCD01`、中继 boot=5、中继 seq=77；内层帧 = 向量 1 的完整 48 字节帧。

```
relay Key_Up : D56356933693E459F7BAEC0F40092047
outer header : 4A160601246F28ABCD0100050000004D0030 (18 bytes, type=6, ttl=1, len=48)
outer frame  : 4A160601246F28ABCD0100050000004D003087FD7F9D4862F37CED97E789235450A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779EB84AE852EE8FE1B0D8DE136F79779A1800DE (82 bytes)
```

说明：外层用中继的会话密钥加密整个内层原始帧（48B），Nonce = `relay_node_id || relay_boot || relay_seq`；解密外层后必须得到与向量 1 逐字节相同的内层帧，再解密内层得到同一 CBOR 载荷。中继收到 type=6 的帧必须丢弃（禁止二次中继）。**v0.4.5 修正：外层 flags 由 `0x0E` 改为 `0x06`**——第 2 节 flags 表冻结 Relay 行 bit3=0（外层不需 ACK，只对内层有意义），v0.4.1–v0.4.4 的 `0x0E` 是把内层 Data 帧的 flags 原样抄到了外层；内层帧、密钥、Nonce 不变，密文不变、Tag 随 AAD 改变。
````

## 12. 摘录 11：`SCOPE` 第 10 条 —— 新增向量 8 / 9 / 10

#### W §15.9–15.11 向量 8（Rekey 自愈）/ 9（Class B 98B）/ 10（下行 Relay）

`wire/ajp1-wire-v0.4.5.md:1029-1080`（逐字摘录，未改动一个字符）

````markdown
### 15.9 向量 8：Rekey 丢包自愈（复用向量 7 输入）

公共输入与向量 7 相同（DeviceKey `00..1F`、home_id `A0..AF`、hub `246F28ABCDF0`、dev `246F28ABCDEF`、设备 boot=3、hub_boot=7、epoch_new=1、rekey_nonce `000102030405060708090A0B0C0D0E0F`）；旧 `SessionKey_Up`（方向上行、boot=3、epoch=0）`C2952470AE9852ECD94057131AFB9448`。

场景：向量 7 的回复帧在链路中丢失，音箱仍在旧 epoch。

```
ACK (peer_epoch=0, 46B): 4A141601246F28ABCDEF000700000065000C0B24F3CCE028A5CC3A35615E70713822DA5DFCDCDF1B9D6BB96DD164
  header: 4A141601246F28ABCDEF000700000065000C (ver_type 0x14, flags 0x16, hub_boot=7, hub_seq=101, len=12)
  ACK payload (12B): 000000000003000000000000 (ack_seq=0, ack_boot=3, RECEIVED, err=0x00, peer_epoch=0, ch=0, len=0)
  ct : 0B24F3CCE028A5CC3A35615E
  tag: 70713822DA5DFCDCDF1B9D6BB96DD164
resend (66B): 4A130001246F28ABCDEF00030000006500209AB4C4C1C9AE0697519358E17CCFDDEE1B63451C56A4810D067140C2D7582C2B223A32720AF38B09B9D66733D8E6C7AD
  header: 4A130001246F28ABCDEF0003000000650020 (ver_type 0x13, flags 0x00, boot=3, seq=101, len=32)
  plaintext == 向量 7 回复 CBOR (32B): A4000001184502A2181A01181C503E47F521169A2C6FC569967401DB7BF00300
  ct : 9AB4C4C1C9AE0697519358E17CCFDDEE1B63451C56A4810D067140C2D7582C2B
  tag: 223A32720AF38B09B9D66733D8E6C7AD
```

断言（脚本实测）：ACK 用旧 `SessionKey_Down` 解开、`peer_epoch=0 < 1`，用新 `SessionKey_Down` 解必 `InvalidTag`；重发帧先试新 `SessionKey_Up` 必 `InvalidTag`、再试旧 `SessionKey_Up` 解开，明文与向量 7 回复 CBOR 逐字节相同，HMAC `3E47F521…` 与新钥验算一致 → 音箱收敛。重发帧与向量 7 回复帧的密文不同（seq 0→101，Nonce 不同），明文相同——这正是“同一份回复 CBOR、旧计数空间继续递增”的含义。

### 15.10 向量 9：Class B 的 pending_cmd 捎带 0x45（98B）

公共输入与向量 7 相同；ACK 由音箱发出（hub_boot=7、hub_seq=102），旧 `SessionKey_Down` 加密。

```
ACK frame (98B): 4A141601246F28ABCDEF0007000000660040EA4EDC5E45B09A24EDF2816FB42CFE9F6FE6754EFC1564E89AF3BD2FD8195940C5A6D7CF24424E1BE0E58815564240F2C53CAA3F73EB669DC730A81CC83287B4B0699BDE41B920F0CB619B18911AB18C
  header: 4A141601246F28ABCDEF0007000000660040 (ver_type 0x14, flags 0x16, hub_boot=7, hub_seq=102, len=64)
  ACK payload (64B): 000000000003000000000000 (12B 固定部分，peer_epoch=0) + 33 (pending_cmd_len=51) + 向量 7 请求 CBOR (51B)
  ct : EA4EDC5E45B09A24EDF2816FB42CFE9F6FE6754EFC1564E89AF3BD2FD8195940C5A6D7CF24424E1BE0E58815564240F2C53CAA3F73EB669DC730A81CC83287B4
  tag: B0699BDE41B920F0CB619B18911AB18C
```

断言（脚本实测）：整帧 18+12+1+51+16 = 98B；解密后 `pending_cmd_len=51`，其后 51 字节与向量 7 请求 CBOR `A4000001184502A3181A01181B50000102030405060708090A0B0C0D0E0F181C50CC5B31A57D5C975AE24AF41733B1A7D10300` 逐字节相同。

### 15.11 向量 10：下行 Relay 外层（音箱计数）

公共输入：中继 DeviceKey `33..33`、中继 node_id `246F28ABCD01`（与向量 5 相同）；中继 `SessionKey_Down`（方向下行、hub_boot=7、epoch=0）`85CBD102C1134906A03752BA919BD1A8`；内层帧 = 向量 2 的 ACK。

```
inner frame (46B): 4A145601246F28ABCDEF00070000002A000CE19FFF4A3ECE36168BAD33C3FF1A0A8D280AACDAD0C493B7A62B4968
  header: 4A145601246F28ABCDEF00070000002A000C (ver_type 0x14, flags 0x56, hub_boot=7, hub_seq=42, len=12)
  ct : E19FFF4A3ECE36168BAD33C3
  tag: FF1A0A8D280AACDAD0C493B7A62B4968
outer frame (80B): 4A161601246F28ABCD01000700000067002EE30D57CD2057BEDC44BEBC8352B1E9E208CC0327BCE885B12510D96BA7C9E620482807054C2DAAD84A6BCDBB514FAE616CDAB6E8ADA09A886694C2C4ED83
  header: 4A161601246F28ABCD01000700000067002E (ver_type 0x16, flags 0x16, peer_id=中继 node_id, boot=7, hub_seq=103, len=46)
  outer Nonce: 246F28ABCD01 || 0007 || 00000067 (relay_node_id || hub_boot || hub_seq)
  ct : E30D57CD2057BEDC44BEBC8352B1E9E208CC0327BCE885B12510D96BA7C9E620482807054C2DAAD84A6BCDBB514F
  tag: AE616CDAB6E8ADA09A886694C2C4ED83
```

断言（脚本实测）：中继用自己的 `SessionKey_Down` 解开外层，得到内层帧；目标设备用自己的 `SessionKey_Down` 解开内层，得到向量 2 的 12B ACK 载荷。**与 DeepSeek 原案的偏差（按规范为准）**：原案要求“内层帧与向量 2 的 ACK 逐字节相同”，但 §11 要求音箱在经中继投递的下行 Data/ACK 内层帧头置 `flags.bit6=1`，故内层 flags 为 `0x56`（不是 V2 的 `0x16`）；密文前 12 字节与 V2 相同（同钥同 Nonce 同明文，AAD 只差 flags 一字节），Tag 不同。外层 flags `0x16`（常电、L3、下行，bit3=0）符合第 2 节 Relay 行。
````

## 13. 摘录 12：主协议「单一字典」（M §8.5 + §8.6 全文）

`SCOPE` 第 5 条要求主协议 §4.1/§8.4/§8.5/§8.6/§11.4 只保留一套字段名。下面三段是主协议侧对应原文；线级键名的唯一来源是 W §8.3（本次未改动，不重贴）。

#### M §4.1 中继去重（`message_id` 五字段）

`protocol/ajp1-main-v0.3.6.md:131-131`（逐字摘录，未改动一个字符）

````markdown
- **中继（封装式，原始帧不动）**：市电 Class A 设备（灯、雷达、插座）听到纽扣电池设备的广播后转发一跳；传感器只需够到最近的市电设备，不用直达音箱。中继不修改原始帧——原始帧的 AEAD 标签必须原样通过验证；中继另做一层封装：中继头（含中继 node_id、跳数 ttl）+ 原始帧原样 + 中继自己的认证（用中继的设备密钥算）。ttl 只在封装层递减，原始帧内 ttl 恒为 1。去重：音箱与中继按 `message_id`（`home_id` + `node_id` + `key_epoch` + `boot` + `seq`）缓存最近转发过的消息，重复的直接丢弃。权限：只有已配对、常电、声明了中继能力的 Class A 设备才能当中继。中继可用 BLE 转发，也可由中继设备经 ESP-NOW 转给音箱。
````

#### M §8.5 按设备类型的消息定义 + §8.6 命令执行结果与幂等性

`protocol/ajp1-main-v0.3.6.md:388-458`（逐字摘录，未改动一个字符）

````markdown
### 8.5 按设备类型的消息定义

**单一字典（v0.3.6，冻结）**：字段名以线级规范 §8.3 为唯一来源；主协议不得定义第二套字段名，也不得维护“JSON 别名 ↔ 线级键名”映射表（别名表等于把第二套字典合法化）。本表只写线级键名；JSON 只是同一字段名的 JSON 编码。

| 类型 | 上报事件（`event` + `data`） | 接受命令 |
|---|---|---|
| `radar` 雷达 | `presence` 有人 `{"room"}`；`absence` 无人 `{"room","duration"}`；`fall_suspected` 疑似跌倒；`fall_confirmed` 确认跌倒 `{"room","conf"}`；`still` 长时间静止 `{"room","duration"}` | — |
| `light` 灯 | `on` / `off` 状态 `{"state"}` | `on` / `off` / `brightness` `{"bri":0-100}`（线级命令 `0x40 light_set`，见线级规范 v0.4.5 第 8.6 节） |
| `switch` 开关 | `on` / `off` | `switch_set` `{"state":0/1}`（线级命令 `0x46`，见线级规范 v0.4.5 第 8.6 节；线级禁止命令侧复用上报枚举 `on`/`off`） |
| `sensor` 传感器 | `door` 门开关 `{"state"}`；`temp` 温度 `{"temperature"}`；`hum` 湿度 `{"humidity"}`；`smoke` 烟雾；`gas` 燃气；`water` 漏水；`motion` 移动 | — |
| `medbox` 药箱 | `taken` 已取药 `{"slot"}`；`missed` 漏服 `{"slot"}`（须带计划服药时间与时区，仅网关生成）；`low` 药量不足 `{"slot"}`；`opened` 开盖 | `remind` 提醒 `{"slot","mode"}`（线级命令 `0x41`，只传亮几号格的灯 + 蜂鸣模式，不传中文提示语——语音播报是音箱的活，别往 ESP-NOW 里塞 UTF-8 中文） |
| `sos` 求助按钮/挂件 | `sos` 求助 `{"room"}`；`cancel` 取消求助 | `confirm` 已收到（线级命令 `0x42 sos_confirm`） |

**事件生命周期（统一）**：每个事件必须有唯一 ID、发生时间、来源设备与状态，走完「产生 → 确认 → 升级 → 取消/解除 → 归档」。`cancel` 是全类型统一的取消语义（雷达跌倒取消与 SOS 取消同义）；`fall_suspected` → `fall_confirmed` 的转换规则：设备层按撞击与静止特征初判为疑似，音箱层按语音确认或超时未应答升级为确认，特征明确时设备可直接发 `fall_confirmed`；`still` 长时间静止不等于跌倒，不得默认直接升级紧急告警；`smoke`、`gas` 须区分检测值、报警状态与传感器故障三个语义。这样多个传感器同时检测到同一件事时，音箱不会产生一堆互相矛盾的报警。

示例——雷达上报跌倒（网关层 JSON）：

```json
{"v":1,"id":"radar-01","type":"radar","event":"fall_confirmed","data":{"room":"bedroom","conf":0.92},"seq":128,"boot":3,"level":3}
```

示例——药箱上报已取药：

```json
{"v":1,"id":"medbox-01","type":"medbox","event":"taken","data":{"slot":2},"seq":57,"boot":3,"level":0}
```

音箱下发控制消息用同样格式，`event` 为命令，`data` 带参数。新类型由社区提案加入，类型名一经发布不再改含义，只追加。

#### 事件数据字段与枚举（JSON ↔ CBOR 转换表）

JSON 用可读字符串/小数（`room:"bedroom"`、`conf:0.92`），CBOR 用整数枚举与定点整数（`room:0`、`conf:92`）；网关按本表翻译。

| 字段 | JSON | CBOR | 单位/精度 |
|---|---|---|---|
| `room` | `"bedroom"` 等房间名 | 枚举：0=卧室、1=客厅、2=卫生间、3=厨房、4=其他 | 房间枚举，空中只用整数；空中收到 text 类型的键 0 整包丢弃并计数（错误码 0x0C，见线级规范 v0.4.5 第 8.3 节） |
| `conf` | `0.92` | 整数 0–100 | 百分比 |
| `temperature` | `25.3` | 整数，0.1°C 定点（如 25.3°C 传 253） | 摄氏度 |
| `humidity` | `60` | 整数 0–100 | 相对湿度 % |
| `duration` | `45` | 整数 | 秒 |
| `planned_time` | Unix 秒 | 整数 | UTC 秒（missed 事件必填，仅网关生成） |
| `tz_offset` | `480` | 整数 | 分钟，东八区 +480（missed 事件必填，仅网关生成） |
| `value` | 检测值 | 整数 | 单位按传感器类型（烟雾/燃气） |
| `alarm` | `true` | 布尔 | 是否报警（与检测值、故障分开） |
| `fault` | `false` | 布尔 | 传感器故障（与检测值、报警分开） |

每个事件允许的字段（`*` 为必填）：

| 事件 | 允许字段 |
|---|---|
| `fall_suspected` / `fall_confirmed` | `room*`、`conf*`、`duration` |
| `sos` | `room` |
| `door` | `room`、`state*` |
| `water` | `room*` |
| `smoke` / `gas` | `room*`、`value*`、`alarm*`、`fault` |
| `temp` / `humidity` | `room*`、`temperature*` / `humidity*` |
| `motion` | `room*`、`conf` |
| `missed` | `slot*`、`planned_time*`、`tz_offset*`（仅网关生成，见线级规范 v0.4.5 第 8.5 节） |
| `reminder_ack` | `slot*` |
| `battery_low` | `bat*`（线级键 17，电量 %；`level` 键已废止，见线级规范 v0.4.5 第 8.3 节） |
| `tamper` | `room*` |
| `online` / `offline` | 无数据字段 |

非法值处理：超出范围或类型错误的值，网关丢弃该字段并计数，整包不丢；必填字段缺失则整包丢弃并计数。

### 8.6 命令执行结果与幂等性

- 命令**不带 `msg_id`**：线级命令 Registry 里没有 `msg_id` 字段（见线级规范 v0.4.5 第 8.6 节）；设备执行后回 `command_result`，带 `correlation_id`（关联请求：空中回传 6 字节字节串 = 承载该命令的那一帧的 `hub_boot` 2B + `hub_seq` 4B，ACK 捎带时取 ACK 帧头、独立下行 Data 时取该 Data 帧头；音箱按发送方 `node_id` + 该 6 字节关联；只用 4 字节 `hub_seq` 会在音箱重启后与旧未完成命令的 `seq` 碰撞，见线级规范 v0.4.5 第 9、12 节）、`status`（`success`/`failed`）、`error_code`、`reported_state`（设备实际状态）。`msg_id` 只作为网关内部概念保留（`home_id` + `node_id` + `key_epoch` + `boot` + `seq`，见线级规范 v0.4.5 第 12 节术语对照），不上空口。
- 尽可能用目标状态命令（灯 `0x40 light_set` 带 `state`、开关 `0x46 switch_set` 带 `state`），不用切换命令（`toggle`，重复执行会状态反转）；`on`/`off` 仅作上报枚举，不得在命令侧复用（见线级规范 v0.4.5 第 8.2、8.6 节）；所有命令按「重复执行无副作用」设计。

---
````

#### M §11.4 Topic 规范（CBOR↔JSON 逻辑同构 + 事件 30–32 落地）

`protocol/ajp1-main-v0.3.6.md:547-563`（逐字摘录，未改动一个字符）

````markdown
### 11.4 Topic 规范

```
elder/{home_id}/device/{device_id}/event    设备上报（音箱发布）
elder/{home_id}/device/{device_id}/command  下发命令（手机/云发布，音箱订阅）
elder/{home_id}/hub/status                 音箱状态（在线/离线/设备数）
```

MQTT Payload 与线级 CBOR **逻辑同构、编码不同**（空中是确定性 CBOR，MQTT/HA 是 JSON）；网关负责 CBOR 与 JSON 的确定性字段映射，不得改变事件语义、字段取值或事件身份。**Topic 中的 `home_id` 写死小写 hex（32 字符文本表示）**，即 16 字节 `home_id` 的小写十六进制字符串；不得用二进制、Base64 或大写 hex。

**网关生成事件 30–32 的 MQTT 落地（v0.4.4）**：线级事件 30–32 不上空口，由网关直接发布到 MQTT/HA（见线级规范 v0.4.5 第 8.2 节）：

| 事件 | Topic | 必带字段 |
|---|---|---|
| 30 `device_revoked` | `elder/{home_id}/device/{device_id}/event` | `node_id`、`serial`、`reason`（吊销原因：本地删除 / CRL 命中） |
| 31 `pair_attempt_blocked` | `elder/{home_id}/hub/event` | `link_mac`（被锁定的链路 MAC）、`level`（配对级别）、`until`（锁释放时间，Unix 秒） |
| 32 `device_needs_repair` | `elder/{home_id}/device/{device_id}/event` | `node_id`、`observed_boot`（观测到的倒退 boot 值） |
````

## 14. 复现入口（`SCOPE` 第 12 条）

脚本现在**从 `.md` 自身抽取公布值**，所以“改文档一个字节、脚本必须失败”这条判据可以被证伪。本地跑法：

```bash
pip install cbor2 cryptography
python3 tools/verify_vectors.py          # 期望：末行输出全部 PASSED，退出码 0
```

自检判据（建议每位评审方都做一次，约 30 秒）：

1. 原样跑 → 退出码 0，V1–V10 全 PASSED；
2. 把 `wire/ajp1-wire-v0.4.5.md` 里任一公布十六进制改掉 1 个字符 → 脚本**必须**非 0 退出；
3. 改回，再跑 → 仍为 0。

若第 2 步仍退出 0，说明脚本对该字段没有字面断言，该向量的“已冻结”是空的。

## 15. 表决模板（AJP1-LC/1，直接填即可）

```
AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.5 M=v0.3.6 | TS=<日期>
VERDICT: FREEZE / HOLD / BLOCKED
P0-1: [<文件 §节>] <一句话缺陷> | FIX: <可执行改法> | EV: <原文定位或字节级证据>
P1-1: ...
VEC: V1 OK/FAIL | V2 ... | V10 OK/FAIL
NOTE: <方法说明：是否跑了 T、是否独立复算>
FLAG: <对请求方两条 FLAG 的 CONFIRM/DISPUTE>
```

`BLOCKED` 只用于“材料未取得”这类客观原因；本文即为消除该状态而做。若仍缺某项材料，请在回复里点明**缺哪一节**，下次只补那一节。
## 16. 已知边界（供判断本包是否足够）

- 本包**不含** W §8.3 键表全文（v0.4.4 已冻结，本次未改）。若评审需逐键核对主协议 §8.5 的字段名，请取 W §8.3；线级 `wire/ajp1-wire-v0.4.5.md:502-582` 即该节范围。
- 本包**不含** W §7.2 四步握手的完整帧布局（只要判定取模常量，摘录 3 已足）；完整内容在 `wire/ajp1-wire-v0.4.5.md:290-466`。
- **换行符**：仓库文件为 CRLF，本文摘录统一为 LF；**除换行符外未改动一个字符**。上表 SHA256 是对仓库原始字节（含 CRLF）计算的，与 `sha256sum` 结果一致。
- 本包**不含** `tools/verify_vectors.py` 源码。若需逐行审脚本（例如确认“抽取了几个值”），请用 §0.1 的 CDN 取，或要求提供方把该文件单独附送（40KB，可附件）。
