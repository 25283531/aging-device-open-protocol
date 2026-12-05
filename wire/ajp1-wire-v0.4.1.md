# 适老化设备开放协议：安全与线级协议规范（v0.4.1）

> 状态：独立技术规范草案（v0.4.1），公开征求意见。**本规范是主协议 v0.3.2 的线级 companion：凡涉及空中帧格式、密钥派生、配对握手、CBOR 编号之处，以本规范为准；与 v0.3.2 第 5、7、13 节冲突时，以本规范为准。** 目标：两个互不认识的开发者照着本规范实现，应该能直接发现、配对、加密通信、确认事件和恢复连接，不需要私下协调字段含义。
> v0.4.1 改动（2026-12-05）：按两份 v0.4-draft 评审（ChatGPT、Gemini）做的受控技术修订，不推翻架构。配对密钥派生独立成章（X25519/SPAKE2+、K_handshake、DeviceKey、Finished）、L1 双向绑定（设备签 transcript、音箱发证书）、信标带音箱凭证（L1 证书 / L2-L3 公钥）、ACK 加 ack_boot 与 error_code、CBOR Registry 补齐（23–25 号键、删重复键 12、全 29 事件字段表、schema_version）、中继重放统一（最高序号 + 64 位滑动窗口位图）、事件身份与取消授权改名、CRL 即时吊销、测试向量增至 5 组（含握手与中继）+ 失败场景。评审原文见 workspace/user/files/chatgpt-35ea96e2.txt、gemini-91f54b4c.txt。冻结与否待下轮评审后定。

## 1. 约定

- “必须/不得”按 RFC 2119 理解。
- 所有多字节整数用网络字节序（Big Endian）。
- 十六进制统一大写、无空格。
- 帧头固定 18 字节；空中不传字符串设备 ID（`node_id` 是 6 字节二进制，见 2.3 节）。
- 本规范不重复主协议的架构、设备分类与消息语义，只写死线级实现细节。

## 2. 帧头（18 字节）

```
 0        1        2        3        4-9       10-11    12-15    16-17
+--------+--------+--------+--------+----------+----------+----------+--------+
| magic  | ver_   | flags  | ttl    | peer_id  | boot     | seq      | len    |
| 0x4A   | type   |        |        | (6B)     | (2B)     | (4B)     | (2B)   |
+--------+--------+--------+--------+----------+----------+----------+--------+
```

| 字段 | 长度 | 说明 |
|---|---|---|
| `magic` | 1B | 固定 `0x4A` |
| `ver_type` | 1B | 高 4 位协议版本（v1 = 1），低 4 位帧类型：0=Beacon、1=Discover、2=Pair、3=Data、4=ACK、5=Probe、6=Relay、7–15 预留 |
| `flags` | 1B | bit0 电源（0=常电、1=休眠）；bit1–2 告警级（L0–L3）；bit3 需 ACK（1=需要）；bit4 方向（0=上行、1=下行）；bit5–7 预留，发送填 0，接收忽略 |
| `ttl` | 1B | 跳数，原始帧恒填 1；中继跳数由中继封装层记录（见第 11 节） |
| `peer_id` | 6B | **业务对端设备标识，见 2.1 节** |
| `boot` | 2B | 发送方 `boot_counter` 低 16 位（见第 4 节） |
| `seq` | 4B | 发送方序号，同一方向单调递增（见第 4 节） |
| `len` | 2B | 载荷字节数（不含帧头与 Tag） |

帧尾附 16 字节 AEAD 认证标签。**Nonce 不单独传输**：AEAD 的 12 字节 Nonce 由 `peer_id(6B) || boot(2B) || seq(4B)` 隐式拼接；整个 18 字节帧头作为 AAD（附加认证数据）参与认证。

**MTU 两条线（必须显式区分）**：

| 场景 | 整帧上限 | CBOR/载荷上限 |
|---|---|---|
| 直连 | 250 字节 | 250 − 18（帧头）− 16（Tag）= **216 字节** |
| 经中继（见第 11 节） | 内层原始帧 ≤ 216 字节 | 216 − 18 − 16 = **182 字节** |

### 2.1 `peer_id` 语义（v0.3.2 修正）

星型拓扑下，每一帧业务/ACK 永远发生在“音箱 ↔ 某一台设备”之间。`peer_id` **恒填业务对端设备的 6 字节 `node_id`**，靠 `flags.dir` 区分谁发给谁：

| 帧类型 | `peer_id` 填什么 |
|---|---|
| Data(3) / ACK(4) 上行（dir=0） | 发送设备的 `node_id`；音箱直接查表取该设备的 `SessionKey_Up` |
| Data(3) / ACK(4) 下行（dir=1） | 目标设备的 `node_id`；无论 ESP-NOW 广播还是 BLE 广播，其他设备比对明文帧头这 6 字节，1 微秒内直接丢弃，绝不碰 AES |
| Beacon(0) | 音箱的 `hub_node_id` |
| Discover(1) / Pair(2)（未分配 `node_id` 前） | 设备链路 MAC（临时标识，仅用于发现与配对；`node_id` 在 Pair_Finish 中分配，见第 7 节） |
| Probe(5) | 发送设备的 `node_id` |
| Relay(6) 外层 | 中继设备的 `node_id`（内层原始帧的 `peer_id` 不变） |

### 2.2 `node_id` 与 MAC 的关系

- `node_id` 是配对时音箱分配的 6 字节稳定设备身份，配对后永不改变；BLE 隐私地址轮换、Wi-Fi 信道切换都不影响它。
- 链路层 MAC / BLE 地址只作链路地址，不作设备身份。演示报文里的 `24:6F:28:AB:CD:EF` 是 `node_id`，不是 MAC 地址——v0.3.2 第 5.2 节示例措辞按此修正。
- 默认分配策略：首次配对时 `node_id` 可取设备 MAC，但必须当作独立标识存储；此后 MAC 变化不得改变 `node_id`。

### 2.3 序列化规则

- 空中帧固定 18 字节；发送时逐字段序列化，接收时逐字段解析；**不允许直接把 C 结构体的内存当作无线报文发送**（编译器可能在 `seq` 等成员间插入填充字节，`packed` 也要处理非对齐访问与字节序）。参考实现提供统一的 `encode_header()` 与 `decode_header()`。

## 3. 密钥体系与派生

### 3.1 三级密钥（职责已统一）

| 密钥 | 用途 | 存放与规则 |
|---|---|---|
| 网络根密钥 | 网关本地密钥管理：派生音箱身份签名密钥、加密存储音箱配对表 | 只留音箱本地，永不外发、永不下发给设备；**不派生设备独立密钥** |
| 设备独立密钥（32B） | 每台设备独立认证、加密 | 配对握手产生（见第 7 节），每台独立；一台设备被吊销只影响它自己 |
| 会话密钥（16B） | 实际通信加密，上下行独立 | 确定性派生（见 3.2 节），不做交互式轮换 |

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

## 4. 计数器与防重放

### 4.1 `boot_counter`（单调计数，防回滚）

- 设备维护一个 32 位 `boot_counter`，作为**全局唯一、只增不减的独立 NVS 键**（配合 `RTC_DATA_ATTR` 镜像）。**`boot_count` 彻底移出双槽配对结构**——回滚恢复旧配对槽时一旦读回旧 `boot_count`，计数就会倒退、在旧密钥下重用 Nonce。
- 只有真正冷启动（断电/换电池/异常重启）时 `boot_counter + 1`，且**必须在 NVS 可靠提交之后，设备才允许用该 boot 发送加密报文**。
- Deep Sleep 唤醒（`esp_reset_reason() == ESP_RST_DEEPSLEEP`）直接续用 RTC 内存里的 `boot` 与 `seq`，不写 NVS、不自增 `boot`。
- 计数器读取、提交或完整性校验失败时，设备进入安全故障状态（本地声/光提示），**不允许继续使用可能重复的 Nonce**。
- 帧头 `boot` 字段 = `boot_counter` 低 16 位。音箱按设备维护上次 `boot`；同一 `key_epoch` 内 `boot` 倒退 → 拒绝该包并要求重新配对。`boot` 从 65535 回绕到 0 时，设备必须先完成重新配对（`key_epoch` +1）才能继续发送，禁止静默回绕。
- 音箱端 `hub_boot` 采用同样的单调计数保护（32 位持久化、提交后才用、失败进安全故障）。

**计数器威胁模型（必须区分的四级）**：NVS 独立存储 + RTC 镜像能防住前三级，防不住第四级——不得向开发者暗示普通 NVS 计数器能抵御一切回滚。

| 级别 | 场景 | 本规范的防护 |
|---|---|---|
| 1 | 意外断电、写入中断 | 提交后才用新 boot；写入失败重试备份槽，持续失败进安全故障 |
| 2 | Flash 数据损坏 | NVS 槽带 CRC/MAC 校验，校验失败进安全故障，不发加密报文 |
| 3 | 配对槽回滚 | `boot_count` 不在双槽结构里（见 4.1 节），回滚不倒退 |
| 4 | 恶意恢复旧 Flash 镜像（物理攻击者） | **超出 v1 威胁模型**；需 Secure Boot + Flash Encryption + 防回滚 eFuse 等硬件支持，v1 不承诺仅凭普通 NVS 计数器抵御 |

**复位与边界规则**：

- 复位原因分类：真冷启动（断电/换电池）→ `boot_counter + 1`；Deep Sleep 唤醒 → 续用 RTC 值；看门狗/软件复位 → 按真冷启动处理（RTC 内存不可信时一律当冷启动）；欠压复位 → 当冷启动处理并校验 NVS 完整性。
- RTC 数据损坏时：丢弃 RTC 镜像，读 NVS 计数器并校验，校验通过则 `boot_counter + 1` 继续，校验失败进安全故障。
- NVS 写入失败时：重试备份槽；持续失败进安全故障，不发加密报文。
- `key_epoch` 达到 `0xFFFF` 时：设备必须恢复出厂配对并从头重新配对（`key_epoch` 回 0），不得静默回绕。
- 重新配对失败时：**允许继续使用旧密钥**——失败的重新配对不得销毁正在工作的旧配对，旧配对保留到新配对成功为止。

### 4.2 `seq`（序号）

- 32 位，同一台设备、同一方向一个计数空间；**ESP-NOW 与 BLE 共用**，不得让两种传输各自从零开始计数。
- 达到上限前（`seq ≥ 0xFFFFFF00`）必须先完成密钥更新握手或重新配对，在新 `key_epoch` 下重置 `seq`；禁止静默回绕。
- 同一消息重传必须复用完全相同的密文和认证标签；不得用相同 Nonce 加密修改后的报文。

### 4.3 重放保护

- 滑动窗口 + 消息唯一标识（`node_id` + `boot` + `seq`）+ 持久化去重记录；不得简单丢弃所有小于上次序号的消息（无线可能乱序、重传、延迟）。音箱与设备双方都要维护重放窗口。
- 帧头里的 `boot` 与 `seq` 永远代表**当前发送方**的计数；上下行会话密钥独立（见 3.2 节），音箱重启与设备重启互不影响。

## 5. 信标（Beacon，type 0）

- 音箱周期广播信标，新设备先听信标再发发现包，不用逐信道全扫。
- 信标帧结构：18 字节帧头 + 3 字节载荷 + 音箱凭证 + 64 字节 Ed25519 签名。

| 段 | L1 商业 | L2/L3 |
|---|---|---|
| 帧头 | 18B | 18B |
| 载荷 | 3B | 3B |
| 音箱凭证 | 紧凑音箱证书 116B（同 7.1 节证书格式，`device_type`=6） | 音箱 Ed25519 公钥 32B（TOFU） |
| 签名 | 64B | 64B |
| **总计** | **201 字节** | **117 字节** |

载荷（定长二进制）：

| 字段 | 长度 | 说明 |
|---|---|---|
| `channel` | 1B | 音箱当前 Wi-Fi 信道（1–13） |
| `pair_window` | 1B | 配对窗口是否打开（0=关闭、1=打开） |
| `cap` | 1B | 音箱能力位图：bit0 支持 BLE、bit1 支持中继、bit2 支持 HA、bit3–7 预留 |

**`len` 规则（写死）**：`len` 永远表示“紧跟帧头、除去末尾校验/签名块之前的载荷字节数”——Data/ACK 不含 16B Tag，Beacon 填 `3 + 凭证长度`（L1 填 119，L2/L3 填 35），不含 64B 签名。解析器用同一逻辑校验总帧长。

**签名输入（确定性，覆盖完整帧头）**：

```
signed_data = header(18B) || payload(3B) || credential(116B 或 32B)
signature   = Ed25519_Sign(hub_identity_key, signed_data)   (64B)
```

签名覆盖全部 18 字节帧头（含 magic、ver_type、flags、ttl、len）与载荷、凭证；`ver` 与 `ver_type` 是同一字段的两种说法——签名数据里没有单独的 `ver` 字节，帧头 `ver_type` 高 4 位即协议版本。帧头 `peer_id` 必须与凭证里的音箱公钥对应，帧头 `boot`/`seq` 必须与被签名的同一组值完全一致。

设备验签时必须同时校验三项，缺一不可：

1. 凭证有效：L1 用预置 Root CA 公钥验证音箱证书链（证书格式、有效期、吊销策略见 7.1 节；音箱证书轮换走固件更新发新证书，旧证书在有效期内继续有效）；L2/L3 记录裸公钥为首次所见（TOFU）。
2. 签名有效（用凭证里的音箱公钥验证），且 `declared_channel == 实际接收信道`（防止今天在信道 6 录下合法信标、明天去信道 11 重放，把设备骗去假信道）。
3. `(hub_boot, beacon_seq)` 严格单调递增。

**未配对设备的处理边界**：L1 设备在首次发现时即可完整验证信标（证书链 + 签名）；L2/L3 设备把信标仅作明文线索（读取 `channel` 与 `pair_window`），音箱身份的真正验证留在第 7 节 Pair_Auth 握手阶段完成——Pair_Auth 里音箱用同一把身份密钥对 transcript 签名，与信标里的公钥绑定，TOFU 在此确认。已配对设备用本地保存的 `hub_pubkey` 强制执行以上三项校验。

**BLE 信道说明修正**：BLE 广播信道 37（2402MHz）、38（2426MHz）、39（2480MHz）位于 Wi-Fi 信道 1/6/11 中心频率之间，但与 Wi-Fi 频谱存在重叠与邻信道干扰，不是完全隔离的保护频段。AFH（自适应跳频）只针对 BLE 连接的数据信道，不能理解成它会自动避开被 Wi-Fi 占用的广播信道。v0.3.2 第 4.1 节“天生落在缝隙里”的表述按此修正。

## 6. 发现（Discover，type 1）

- 配对前明文发送，不含隐私数据。`peer_id` = 设备链路 MAC（临时标识）。
- 载荷 CBOR：`{0: type, 1: model, 2: fw, 3: cap}`。

| 键 | 类型 | 说明 |
|---|---|---|
| 0 `type` | uint | 设备类型枚举（见第 8 节） |
| 1 `model` | text ≤16B | 型号字符串，如 `"RD-01"` |
| 2 `fw` | uint | 固件版本（主版本×100 + 次版本，如 102 = v1.02） |
| 3 `cap` | uint | 设备能力位图：bit0 支持 BLE、bit1 电池供电、bit2 支持中继、bit3 带本地报警 |

## 7. 配对（Pair，type 2）

### 7.1 三级配对（P0 修正）

| 级别 | 配对方式 | 安全定位 |
|---|---|---|
| L1 商业认证 | Ed25519 证书链 + X25519 | 正式商用 |
| L2 人工确认 | X25519 + 短码 SPAKE2+ + 物理授权 | **推荐 DIY** |
| L3 开发者模式 | X25519 + 物理授权 + TOFU | 仅限实验，须显式开启 |

- 物理按键只作为授权条件，不代替身份认证。TOFU 只表示首次信任，不等于首次身份经过可信验证——**L3 不得称为可靠的身份认证**。
- L2 短码：4 位数字，印在设备标签上（DIY 设备写在开发控制台）；配对时由操作者在音箱侧输入（语音或管理页），SPAKE2+（RFC 9383）以此为口令；**连续失败 3 次锁定并关闭配对窗口**，防在线暴力枚举。
- L1 证书：**明确禁止 X.509**（标准 X.509 DER 证书 300–500 字节，250 字节单包塞不下）。商业证书用紧凑二进制格式（≤128B）：

| 字段 | 长度 | 说明 |
|---|---|---|
| `magic` | 2B | 固定 `"CC"` |
| `version` | 1B | 证书格式版本，v1 = 1 |
| `dev_pubkey` | 32B | 设备 Ed25519 公钥 |
| `device_type` | 1B | 设备类型枚举 |
| `model_id` | 4B | 厂商分配的型号 ID |
| `serial` | 8B | 设备序列号 |
| `expiry` | 4B | 证书过期时间（Unix UTC 秒） |
| `ca_signature` | 64B | 协议方 Root CA 对以上全部字段的 Ed25519 签名 |

合计 116 字节。音箱内置 Root CA 公钥验证证书链；证书吊销走固件下发的 CRL（见第 13 节）。

### 7.2 四步握手（多步短帧）

Pair 帧用同样的 18 字节帧头；`peer_id` 在 `node_id` 分配前填设备链路 MAC，`node_id` 从配对完成后的首条 Data 帧起生效；`len` = 载荷字节数（明文子类型不含 Tag；Finish 子类型不含 16B Tag）。

**每个子类型的加密状态与完整性保护（必须逐项定义，不得笼统写“握手加密”）**：

| 子类型 | 名称 | 方向 | 加密状态 | 完整性保护 |
|---|---|---|---|---|
| 0 | `Pair_Hello` | 设备 → 音箱 | 明文（无 Tag） | 无——密钥协商尚未完成，transcript 在后续步骤绑定 |
| 1 | `Pair_Cert` | 设备 → 音箱 | 明文（无 Tag），仅 L1 | 证书上的 CA 签名 |
| 2 | `Pair_Auth` | 音箱 → 设备 | 明文（无 Tag） | 音箱 Ed25519 签名（覆盖 transcript 哈希）；L2 附加 SPAKE2+ `pB` |
| 2b | `Pair_Hub_Cert` | 音箱 → 设备 | 明文（无 Tag），仅 L1 | 证书上的 CA 签名（拆分出来是为防单帧超 250B） |
| 3 | `Pair_Finish` | 双向 | **AEAD（K_handshake，见 7.4 节），带 16B Tag** | Finished 校验 |
| 4 | `Pair_Error` | 双向 | 明文（无 Tag） | 载荷带 transcript 哈希前 4 字节（防伪造串扰）；仅能中止配对，不能完成配对 |

错误码：`0x00` 成功；`0x01` 证书无效；`0x02` SPAKE2+ 失败；`0x03` 配对窗口关闭；`0x04` 不支持的协议版本；`0x05` 限流锁定；`0x06` 内部错误；`0x07` 设备已被吊销；`0x08` BOOT_ROLLBACK_OR_EXHAUSTED（音箱拒绝倒退的 `boot` 并通知设备重新配对）；`0x09` REPLAY_DETECTED。

握手消息内容（L1 完整流程；L2/L3 见下）：

| 帧 | 内容 |
|---|---|
| M1 `Pair_Hello` | 设备 X25519 临时公钥（32B）+ 设备随机数（16B）+ 配对级别（1B） |
| M1b `Pair_Cert`（仅 L1） | 紧凑设备证书（≤128B，见 7.1 节） |
| M2 `Pair_Auth` | 音箱 X25519 临时公钥（32B）+ 音箱随机数（16B）+ 音箱 Ed25519 公钥（32B）+ 音箱对 transcript 哈希的签名（64B）；L2 附加 SPAKE2+ `pB`（32B） |
| M2b `Pair_Hub_Cert`（仅 L1） | 紧凑音箱证书（≤128B，同格式，`device_type`=6） |
| M3 `Pair_Finish`（设备 → 音箱） | 设备 Finished MAC（16B）+ **设备 Auth 签名（64B，见下）**，K_handshake 加密 |
| M4 `Pair_Finish`（音箱 → 设备） | `home_id`（16B）+ `dev_node_id`（6B）+ `key_epoch`（2B）+ 音箱 Finished MAC（16B），K_handshake 加密 |

握手步骤：

1. 设备发现（明文信标/发现包，只含设备类型与型号，不含隐私数据）。
2. 双方 X25519 密钥协商（只负责密钥协商，不负责身份认证）；L2 用 SPAKE2+ 代替 X25519（见下）。
3. 身份验证：L1 验 Ed25519 证书链 + **双向私钥持有证明**（见下）；L2 跑 SPAKE2+ 短码；L3 纯按键 TOFU（仅限实验）。
4. 按 7.4 节派生握手密钥与设备独立密钥。
5. 双方交换 Finished / Key Confirmation 消息，验证协商结果一致。
6. 音箱分配 `node_id`（6 字节），随 M4 发给设备；`home_id` 与新 `key_epoch` 同在 M4 中下发；音箱 Ed25519 公钥同时交给设备（用于信标验证，见第 5 节）。
7. 设备保存独立密钥（双槽存储，见 7.3 节）。
8. 双方验证通信，正式加入网络。设备在 M4 解密并验证音箱 Finished 后视为配对完成；音箱在 M3 验证通过并发出 M4 后视为配对完成；设备的首条加密 Data 帧作为存活确认。

**双向私钥持有证明（L1，P0-1 修正）**：只验证书不够——证书只能证明某个公钥由 CA 签发，不能证明当前配对的一方持有对应私钥。攻击者截获一份合法设备证书、换上自己的 X25519 临时公钥就能冒充正版设备。

- 设备在 M3 中附带 **Device_Auth 签名**：用证书对应的 Ed25519 私钥对 `Transcript_Hash`（见 7.4 节）签名（64B）；音箱必须验证该签名，否则配对失败。
- 音箱在 M2 中对 `SHA256(M1 || M1b || M2_fields)` 签名，并在 M2b 中出示自己的紧凑证书；设备用预置 Root CA 公钥验证书链，再验签名。
- **transcript 认证范围（必须写死）**：双方临时公钥、双方随机数、设备证书摘要、双方身份、协议版本、算法套件、角色信息、SPAKE2+ 相关消息。Finished 消息 = `Truncate16(HMAC-SHA256(FK, Transcript_Hash))`，`FK` 见 7.4 节。

**L2 SPAKE2+（冻结细节）**：

- 密码套件：SPAKE2+-P256-SHA256-HKDF（RFC 9383）。
- 口令：4 位 ASCII 数字，直接作为 SPAKE2+ 口令输入，不做预处理；口令印在设备标签上（DIY 设备写在开发控制台），配对时由操作者在音箱侧输入。
- 身份标识：A = 设备链路 MAC（6B），B = `hub_node_id`（6B）；transcript 绑定包含 A、B、`pA`、`pB` 与上下文字符串 `"AJP1-SPAKE2-V1"`。
- 消息流：设备在 M1 中直接携带 SPAKE2+ 的 `pA`（32B，**代替** X25519 临时公钥）；音箱在 M2 中回 `pB`（32B）。SPAKE2+ 本身产出共享秘密，**不再叠加一层 X25519**。
- 随机数：ESP32 硬件随机数（`esp_fill_random`），不得用软件伪随机。
- 失败限速：连续失败 3 次关闭配对窗口并持久化锁定状态（锁定在重启后仍然有效，存 NVS）；解锁须人工在音箱侧操作。
- 安全边界：4 位短码只有一万个可能值，是低成本 DIY 方案；PAKE 防离线猜测，但不能替代在线限速与物理授权流程——L2 的安全强度**不等同于** L1 证书。

### 7.3 双槽配对存储

双槽配对结构（每槽，掉电安全）：

| 字段 | 长度 | 说明 |
|---|---|---|
| `hub_node_id` | 6B | 音箱 node_id |
| `hub_mac` | 6B | 音箱链路 MAC |
| `hub_pubkey` | 32B | 音箱 Ed25519 公钥（信标验证用） |
| `dev_node_id` | 6B | 本设备 node_id |
| `device_key` | 32B | 设备独立密钥 |
| `key_epoch` | 2B | 配对世代计数（见 3.3 节；重新配对时由 Pair_Finish 同步新值） |
| `home_id` | 16B | 家庭标识 |
| `last_channel` | 1B | 上次使用的 Wi-Fi 信道 |
| `slot_magic` | 2B | 槽有效标记 |
| `slot_crc` | 4B | CRC32 / MAC 校验（覆盖以上全部字段） |

- **`boot_count` 不在双槽结构里**（见 4.1 节）；`hub_pubkey`、`hub_node_id`、`dev_node_id` 必须在列——v0.3.2 的双槽清单漏了这三项，按此补齐。
- 写入顺序：写新槽 → 校验 → 翻转活动指针 → 再校验；掉电恢复时以校验通过的槽为准，校验失败的槽视为无效。
- 换音箱：新配对成功前旧配对保留；失败回滚时只切配对槽，全局 `boot_count` 自然自增 1（见 4.1 节），**回滚时 `boot + 1` 再恢复通信**，旧音箱读到新 `boot` 自动派生出同一把新会话密钥，永不失步。

### 7.4 配对密钥派生（完整定义）

本节是配对密钥派生的唯一权威定义，参考实现不得自行决定其中任何一步。

**第 1 步：共享秘密。** 每个配对级别恰好产出**一个**共享秘密，不组合、不叠加：

- L1/L3：`S = X25519(本方临时私钥, 对方临时公钥)`（32B）。临时密钥对每次配对全新生成，不得复用。
- L2：`S = SPAKE2+ 共享秘密`（32B，RFC 9383）；`pA` 在 M1 中发送，`pB` 在 M2 中回传。SPAKE2+ 本身产出共享秘密，**不再叠加 X25519**。

**第 2 步：握手 transcript 与哈希。**

```
Transcript   = M1_payload || M1b_payload(仅 L1) || M2_fields || M2b_payload(仅 L1)
               （按发送顺序拼接各帧载荷；签名本身不计入被签名的 transcript）
Transcript_Hash = SHA-256(Transcript)   (32B)
```

其中 `M2_fields` = 音箱临时公钥 + 音箱随机数 + 音箱 Ed25519 公钥（+ L2 的 `pB`）；音箱在 M2 中的签名覆盖 `SHA256(M1 || M1b || M2_fields)`；设备在 M3 中的 Device_Auth 签名覆盖 `Transcript_Hash`。

**第 3 步：握手密钥。** Salt 与 Info 均写死，不得改动：

```
K_handshake = HKDF-SHA256(IKM=S, salt="AJP1-HS-V1", Info="hs" || Transcript_Hash, 16B)
FK_dev      = HKDF-SHA256(IKM=S, salt="AJP1-HS-V1", Info="fk-dev" || Transcript_Hash, 16B)
FK_hub      = HKDF-SHA256(IKM=S, salt="AJP1-HS-V1", Info="fk-hub" || Transcript_Hash, 16B)
```

`K_handshake` 只依赖共享秘密与 transcript 哈希——**不需要 `home_id`、`dev_node_id`、`key_epoch`**，这就解开了 Finished 密钥的鸡生蛋循环：M4 由 `K_handshake` 加密下发 `home_id` 等字段，设备解密后才算 DeviceKey。

**第 4 步：双向 Finished 校验。**

```
Finished_dev = Truncate16(HMAC-SHA256(FK_dev, Transcript_Hash))
Finished_hub = Truncate16(HMAC-SHA256(FK_hub, Transcript_Hash))
```

M3 载荷 = `Finished_dev || Device_Auth 签名`；M4 载荷 = `home_id || dev_node_id || key_epoch || Finished_hub`。双方各自验证对方的 Finished，不匹配立即中止配对。

**第 5 步：设备独立密钥（最终派生，M4 之后）。**

```
DeviceKey = HKDF-SHA256(IKM=S, salt="AJP1-DK-V1",
            Info="dk" || Transcript_Hash || dev_node_id || home_id, 32B)
```

双方在 M4 之后都有全部输入，分别算出同一把 `DeviceKey`；之后按 3.2 节派生上行/下行会话密钥。

**第 6 步：握手失败时的密钥销毁与状态恢复。** 握手任何一步失败（验签失败、Finished 不匹配、超时、收到 `Pair_Error`）：立即清零内存中的临时私钥、共享秘密、`K_handshake`、`FK_*` 与已派生的 `DeviceKey`；设备回到 UNPAIRED/RECONNECTING 状态，**不得**销毁已有的旧配对（见 4.1 节“重新配对失败时允许继续使用旧密钥”）；连续失败 3 次关闭配对窗口并持久化锁定（见 7.2 节 L2 限速）。

**Pair_Finish 的 Nonce**：直接取帧头 `peer_id || boot || seq`；M3 用 `seq=0`，M4 用 `seq=1`；AAD = 18 字节帧头。`K_handshake` 每次握手全新（临时密钥全新），同一握手内两条 Finish 靠 `seq` 区分 Nonce。

**SPAKE2+ 原语测试向量**：见 RFC 9383 附录 A；本规范第 15 节向量 4 覆盖 X25519 路径的完整握手派生链。

### 8.1 顶层键（已瘦身）

v0.3.2 的顶层键 `0: v` 与帧头 `ver` 重复，`1: id ("radar-01")` 每包白占 10 字节（帧头已有 `node_id`，音箱配对表直接映射出设备短 ID 与类型）。**日常 Data 帧去掉这两项**，一条跌倒包从 26 字节压到 14 字节（见 8.4 节示例）。

| 键 | 类型 | 必填 | 说明 |
|---|---|---|---|
| 0 `type` | uint | 是 | 设备类型枚举（见 8.2 节） |
| 1 `event` | uint | 是 | 事件枚举（见 8.2 节） |
| 2 `data` | map | 否 | 事件数据（键见 8.3 节；无数据时可省略） |
| 3 `level` | uint | 是 | 告警级 L0–L3 |
| 4 `cap` | map | 否 | 能力描述，只在开机后首条消息或能力变化时带 |

确定性 CBOR 编码按 RFC 8949（键按升序、整数最短编码、不用不定长编码）；最大嵌套深度 2；字符串最长 32 字节。

**未知键处理优先级（v0.3.2 矛盾修正）**：未知可选键忽略；未知必填字段（按发送方 schema）→ 整包丢弃并计数。配对时做能力交换（支持的消息 schema 版本），设备只发网关支持的字段——新版本设备不得向旧版本网关发它不认识的必填字段。

### 8.2 枚举 Registry（冻结）

设备类型：0=radar（雷达）、1=light（灯）、2=switch（开关）、3=sensor（传感器）、4=medbox（药箱）、5=sos（求助按钮/挂件）、6=hub（音箱，预留）。

事件（全局枚举）：0=presence、1=absence、2=fall_suspected、3=fall_confirmed、4=still、5=on、6=off、7=door、8=temp、9=humidity、10=smoke、11=gas、12=water、13=motion、14=taken、15=missed、16=low、17=opened、18=sos、19=cancel、20=confirm、21=reminder_ack、22=battery_low、23=tamper、24=online、25=offline、26=heartbeat、27=command_result、28=remind。

房间枚举：0=卧室、1=客厅、2=卫生间、3=厨房、4=其他。

### 8.3 事件数据键 Registry（冻结）

**编码铁律**：同一字段在同一版本中只用一种编码——CBOR 里的 `room` 永远是整数枚举（0–4），`mode` 永远是整数枚举（0/1/2）；JSON 示例里的字符串（`"bedroom"`、`"flash"`）只存在于网关对外翻译层，空中不出现。`state` 枚举：0=关/闭、1=开、2=故障/未知。错误码统一用第 9 节的全局错误码表（配对错误码 0x01–0x09 与投递错误码同表）。

**cap map 内部字段（Data 顶层键 4）**：`{0: ble (布尔), 1: battery (布尔), 2: relay (布尔), 3: local_alarm (布尔), 4: schema_version (整数，当前为 1)}`。设备在 Discover 消息与配对后首条 Data 帧中携带 `schema_version`；Pair_Auth 携带音箱支持的 schema_version，设备只发送不高于该版本的字段。

| 键 | 字段 | JSON | CBOR | 单位/精度 |
|---|---|---|---|---|
| 0 | `room` | `"bedroom"` | 房间枚举 0–4（**只用整数**） | 字符串 ≤32B 时也可用房间名 |
| 1 | `conf` | `0.92` | 整数 0–100 | 百分比 |
| 2 | `duration` | `45` | 整数 | 秒 |
| 3 | `slot` | `2` | 整数 | 药箱格号 |
| 4 | `mode` | `"flash"` | 枚举：0=静音闪灯、1=蜂鸣、2=闪灯+蜂鸣（**只用整数**） | 提醒模式 |
| 5 | `temperature` | `25.3` | 整数，0.1°C 定点（25.3°C 传 253） | 摄氏度 |
| 6 | `humidity` | `60` | 整数 0–100 | 相对湿度 % |
| 7 | `value` | 检测值 | 整数 | 烟雾：遮光率 0.1%/m；燃气：ppm |
| 8 | `alarm` | `true` | 布尔 | 是否报警（与检测值、故障分开） |
| 9 | `fault` | `false` | 布尔 | 传感器故障（与检测值、报警分开） |
| 10 | `state` | `"open"` | 枚举：0=关/闭、1=开、2=故障/未知 | 门/开关状态 |
| 11 | `bri` | `80` | 整数 0–100 | 亮度 % |
| 12 | ~~`level`~~ | — | **已删除（与键 17 `bat` 重复表达同一物理量），不得使用** | — |
| 13 | `planned_time` | Unix 秒 | 整数 | UTC 秒，**仅网关生成，设备不得发送**（见 8.5 节） |
| 14 | `tz_offset` | `480` | 整数 | 分钟，东八区 +480，**仅网关生成** |
| 15 | `loc` | `"bedroom"` | 房间枚举 | 求助位置 |
| 16 | `err` | `0` | 整数 | 传感器自检异常码（0=正常） |
| 17 | `bat` | `85` | 整数 | 电量 %；`0xFE`=未知；`0xFF`=市电供电（电池电量统一用此键） |
| 18 | `rssi` | `-65` | 整数 | dBm |
| 19 | `fw` | `102` | 整数 | 固件版本（见第 6 节） |
| 20 | `correlation` | 整数 | 整数 | 关联命令的 `seq`（音箱按 `node_id` + `seq` 关联；见 9 节） |
| 21 | `status` | `"success"` | 枚举：0=success、1=failed | 命令执行结果 |
| 22 | `error_code` | `0` | 整数 | 错误码（见第 9 节全局错误码表） |
| 23 | `reported_state` | 状态值 | 同键 10 枚举 | `command_result` 附带的设备当前状态 |
| 24 | `event_id` | 12B | 字节串 12B（`node_id` 6B + `boot` 2B + `seq` 4B） | 取消目标事件的标识（见 12 节） |
| 25 | `cancel_reason` | 枚举 | 枚举：0=用户、1=老人确认安全、2=家属、3=管理员、4=误报、5=重复 | 取消原因 |

每个事件允许的字段（`*` 为必填）：`fall_suspected`/`fall_confirmed`：`room*`、`conf*`、`duration`；`sos`：`room`；`door`：`room`、`state*`；`water`：`room*`；`smoke`/`gas`：`room*`、`value*`、`alarm*`、`fault`；`temp`/`humidity`：`room*`、`temperature*`/`humidity*`；`motion`：`room*`、`conf`；`presence`：`room*`、`conf`；`absence`：`room*`、`duration`；`still`：`room*`、`duration`；`on`/`off`：`room`、`state*`；`missed`：`slot*`、`planned_time*`、`tz_offset*`（仅网关）；`reminder_ack`：`slot*`；`taken`：`slot*`；`low`：`slot*`、`bat`；`opened`：`slot*`；`remind`：`slot*`、`mode*`；`confirm`：`slot*`；`cancel`：`event_id*`、`cancel_reason*`；`battery_low`：`bat*`；`tamper`：`room*`；`online`/`offline`：无数据字段；`heartbeat`：`bat`、`rssi`、`fw`、`err`；`command_result`：`correlation*`、`status*`、`error_code`、`reported_state`。

**Schema 版本与未知字段规则**：顶层去掉了版本字段，但版本信息没有消失——帧头 `ver_type` 高 4 位是协议主版本，`schema_version` 在 cap map（键 4）中随 Discover 与首条 Data 帧交换，配对时双方交换各自支持的 schema_version。未知字段的处理按发送方 schema 版本判定：发送方 schema 版本 ≤ 接收方支持版本时，未知字段按必填/可选处理（未知必填字段整包丢弃并计数，未知可选字段忽略）；发送方 schema 版本高于接收方时，接收方只解析自己认识的字段，未知字段一律忽略并计数。**禁止同一字段在同一版本中同时采用整数和字符串两种编码。**

非法值处理：超出范围或类型错误的值，网关丢弃该字段并计数，整包不丢；必填字段缺失则整包丢弃并计数。

### 8.4 报文示例（瘦身后，实测验证）

雷达 `radar-01`（`node_id 24:6F:28:AB:CD:EF`），第 3 次开机，第 128 条消息，卧室确认跌倒，置信度 92%，L3。CBOR 载荷 14 字节：

```
A4 00 00 01 03 02 A2 00 00 01 18 5C 03 03
```

解码：`{0: 0 (radar), 1: 3 (fall_confirmed), 2: {0: 0 (bedroom), 1: 92}, 3: 3 (L3)}`。整帧 48 字节（帧头 18 + 载荷 14 + Tag 16），完整密文见第 15 节测试向量 1。

### 8.5 `missed` 事件归属（v0.3.2 自相矛盾修正）

§5.4 铁律是“设备没有可靠 UTC 时间来源，不得要求设备生成真实 Unix 时间戳”，但 v0.3.2 第 8.5 节却把 `missed` 的 `planned_time` 与 `tz_offset` 标为设备必填——一颗离线电池药箱根本不知道现在是 UTC 几点。**分工改为：药箱只上报物理事件（`opened`、`taken`、`low`）；“早上 8:00 没吃药”这类定时日程与漏服判定由拥有准确时钟和时区的音箱网关计算并生成 `missed` 事件，然后音箱给药箱下发 `remind` 闪灯蜂鸣。** `planned_time` 与 `tz_offset` 仅限网关生成，设备不得发送。

## 9. 确认帧（ACK，type 4）与全局错误码表

- ACK 是加密帧（`SessionKey_Down`，`peer_id` = 目标设备 `node_id`），不是明文回执。
- 载荷（定长二进制 + 可选 CBOR）：

| 字段 | 长度 | 说明 |
|---|---|---|
| `ack_seq` | 4B | 被确认消息的 `seq` |
| `ack_boot` | 2B | 被确认消息的 `boot`（与 `ack_seq` 一起唯一标识一条消息；无它则延迟的 ACK 会与重启后重用的 `seq` 撞车） |
| `delivery_status` | 1B | 0=RECEIVED（已接收）、1=STORED（已持久化）、2=REJECTED（拒绝，见错误码） |
| `error_code` | 1B | `REJECTED` 时必填；非 `REJECTED` 时填 `0x00` |
| `new_channel` | 1B | 0=信道不变；否则为音箱要求切换的 Wi-Fi 信道 |
| `pending_cmd_len` | 1B | 捎带命令长度（0=无） |
| `pending_cmd` | 变长 | 内嵌 CBOR 命令（给 Class B 捎带用，见主协议第 6 节） |

- 停止重传条件：L3 事件收到 `STORED` 才停；L2/L1/L0 事件收到 `RECEIVED` 即停。`REJECTED` 必须带错误码，设备收到后按错误码处理（重发无意义时停发并本地报警）。
- Class B 收到 ACK 捎带的 `pending_cmd` 后，回传 `command_result` 时 `correlation`（键 20）填**这条 ACK 帧头的 `hub_seq`**（即 ACK 帧自己的 `seq`），音箱按 `node_id` + 该 `seq` 关联到下发的命令。

**全局错误码表（配对与投递共用）**：`0x00` 成功；`0x01` 证书无效；`0x02` SPAKE2+ 失败；`0x03` 配对窗口关闭；`0x04` 不支持的协议版本；`0x05` 限流锁定；`0x06` 内部错误；`0x07` 设备已被吊销；`0x08` BOOT_ROLLBACK_OR_EXHAUSTED；`0x09` REPLAY_DETECTED；`0x0A` 未知设备；`0x0B` 认证失败；`0x0C` 格式错误；`0x0D` 命令已过期；`0x0E` 队列已满。

## 10. 探测帧（Probe，type 5）与重连状态机

- Probe 是已配对设备的加密帧（`SessionKey_Up`，`peer_id` = 设备 `node_id`）。载荷：`target_hub_node_id(6B) + probe_seq(2B)`。音箱收到后单播回 ACK（type 4，`new_channel` 带当前信道）。
- **重连机制按传输拆开**（v0.3.2 第 6、7.3 节把 BLE 与 ESP-NOW 的重连混在了一起，必须拆）：

| 设备 | 正常发送 | 失联恢复 |
|---|---|---|
| Class B + ESP-NOW | 上次保存的 Wi-Fi 信道 | 扫描 ESP-NOW 信道（1–13） |
| Class B + BLE | BLE 广播信道（37/38/39） | 重新扫描 BLE 广播，不扫 Wi-Fi 信道 |
| Class A + ESP-NOW | 跟随音箱信道 | 信标与逐信道扫描 |
| Class A + BLE | 周期扫描或常驻扫描 | 重新发现音箱或中继 |

- Class B 失联判定：连续 2 次收不到音箱 ACK 才判定失联/换信道，随即切入主动探测（Active Probe）。每信道只等 20–30ms 是**接收等待时间**，不是整个恢复流程耗时——无线初始化、切换信道、接收窗口和驱动调度都要计入预算；“全信道扫完不到 400ms”是目标值，不是协议保证，待参考实现实测。

## 11. 中继帧（Relay，type 6）

### 11.1 封装格式

- 外层帧头 18 字节（type=6，`peer_id` = 中继设备 `node_id`，`dir` 按方向，`boot`/`seq` 用中继自己的计数）+ 外层载荷（**内层原始帧原样**）+ 外层 16 字节 AEAD Tag（用中继的会话密钥算）。
- 中继**不得修改原始帧一字节**——原始帧的 AEAD 标签必须原样通过验证；外层认证只证明“谁转发了”，不能改变“谁产生了事件”：中继不得修改原始消息的优先级、设备身份、事件类型或原始序号。
- MTU：内层原始帧 ≤216 字节，内层 CBOR ≤182 字节（见第 2 节）。

### 11.2 外层认证与防重放（统一规则）

**重放保护统一采用“最高已接受序号 + 滑动窗口位图 + 持久化重放状态”**，不得同时用“外层 seq 单调递增”和“允许乱序”两套矛盾规则：

- 窗口宽度 64：接受 `seq` 在 `(highest - 64, highest]` 区间内且未在位图中出现过的帧；`seq > highest` 时更新 `highest` 并前移窗口；`seq ≤ highest - 64`（超出窗口）直接丢弃并计数；窗口内重复的 `seq` 直接丢弃（幂等）。
- 设备重启后的恢复：中继与音箱各自把 `highest` 持久化到 NVS；重启后从 NVS 恢复，`highest` 不倒退。
- 多个中继重复转发时的去重：音箱与中继按 `message_id`（`home_id` + `node_id` + `key_epoch` + `boot` + `seq`）缓存最近转发过的消息（64 条 / 60 秒窗口），重复的直接丢弃；`key_epoch` 必须进缓存键，避免重新配对后旧消息与新消息标识冲突。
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

**v1 中继实现规则（两条）**：

- v1 只支持 **1 跳**；外层 Relay 帧头 `ttl` 恒填 `1`；任何中继收到 `ver_type == 6`（type=6）的帧必须丢弃，禁止二次中继。
- 中继在 64 条去重缓存中顺手记下 `(dev_node_id -> source_transport)`，收到音箱发来的下行 Relay 帧时就知道拆封后该往 BLE 还是 ESP-NOW 广播。

### 11.3 下行中继（对称 1 跳）

- 音箱记录每台设备最后一次经由哪个中继听到（`relay_node_id` 存进设备表）；向该设备发 ACK/命令时，音箱把内层 ACK（已用目标设备 `SessionKey_Down` 加密）装进外层 Relay 帧（`peer_id` = 中继 `node_id`，用中继 `SessionKey_Down` 加密）发给中继；中继拆封后**立刻**在设备所用的传输上广播内层帧（BLE 广播或 ESP-NOW 广播）。
- 设备之后被音箱直接听到时，音箱清除该设备的中继路由。
- 权限：只有已配对、常电、声明了中继能力的 Class A 设备才能当中继。

## 12. 事件身份与取消权限

每个事件必须有：

| 字段 | 说明 |
|---|---|
| `event_id` | 原始消息的 `node_id` + `boot` + `seq`（空中唯一标识） |
| `origin_device_id` | 产生事件的设备 `node_id` |
| `event_type` | 事件枚举 |
| `created_at` | 音箱收到时补的 UTC 时间 |
| `current_status` | 产生 / 确认 / 升级 / 取消 / 解除 / 归档 |
| `severity_level` | 告警等级 0–3（原 L0–L3 告警等级改名，与取消授权级别区分） |
| `correlation_id` | 关联 ID：网关内部用 `home_id` + `node_id` + `key_epoch` + `boot` + `seq` 完整形式；空中只用 `node_id` + `boot` + `seq`（见 9 节 `correlation` 键） |

**命名铁律**：`L0–L3` 不得同时表示告警等级与取消授权等级。告警等级一律写 `severity_level`（0–3）；取消授权一律写 `AUTH_DEVICE` / `AUTH_USER` / `AUTH_FAMILY` / `AUTH_ADMIN`。取消消息必须携带目标 `event_id`，并记录取消者身份、取消时间、取消原因和授权级别。授权级别：

| 级别 | 谁能取消 | 条件 |
|---|---|---|
| AUTH_DEVICE 设备自取消 | 产生事件的设备本身 | 仅限非紧急事件（severity 0–2） |
| AUTH_USER 老人确认 | 老人本人（语音/按键） | 可取消自己的 SOS，须语音确认 |
| AUTH_FAMILY 家属确认 | 家属（App/语音） | 须音箱在线且确认老人安全；**音箱离线时取消请求只排队，不生效，报警继续** |
| AUTH_ADMIN 管理员 | 管理员 | 须在管理页操作并留审计记录 |

**铁律：普通设备不能仅凭一个通用 cancel 消息取消其他设备产生的紧急告警。** 两个设备同时检测到同一跌倒时，音箱按 `event_id` 与时间窗口合并成一个事件，不得产生一堆互相矛盾的报警。

## 13. 吊销

- **家庭本地吊销**（设备丢失、损坏、换新）：用户对音箱说“删除设备”或在管理页删除 → 音箱直接从本地配对表抹掉该设备的 `DeviceKey` 并持久化，秒级彻底拉黑，无需联网或升级固件。
- **全局证书吊销**（某批次商用设备私钥泄露）：通过音箱固件更新同步 CRL，拒绝该批次新配对；**音箱可以独立更新本地 CRL（不依赖固件更新），CRL 更新后立即检查现有已配对设备的证书状态，命中者当场吊销**——不得把吊销完全绑定到设备下次固件更新（私钥已泄露时等下次更新会留出过长的风险窗口）。
- 中继被吊销后的处理见第 11.2 节。

## 14. 共存与无线调度

ESP32-S3 只有一套 2.4GHz 射频，Wi-Fi 与 BLE 共用射频资源、时分复用；乐鑫官方共存文档明确指出，某些 BLE Scan 与 ESP-NOW RX 的组合属于性能不稳定场景。**不得仅凭“Wi-Fi 与 BLE 可以共存”就推导出 BLE 扫描、ESP-NOW 接收、语音处理能够同时稳定工作。**

- 不把 BLE 扫描与 ESP-NOW 接收同时稳定运行作为默认前提。
- 中继设备采用明确的接收、缓存、转发时隙（先收后转，不得边收边转抢射频）。
- 音箱对 BLE 扫描设置工作窗口，关键事件优先；音频播放期间限制非必要 BLE 扫描。
- 设计一个单独的无线调度器，统一管理 ESP-NOW、BLE 与 Wi-Fi。
- **C3 BLE 协处理器预留提前进入硬件设计**（音箱主板预留 ESP32-C3 协处理器位 + UART/SPI），而不是只作为以后补救；压力测试不通过时直接启用。
- 扫描占空比、广播间隔、接收成功率、实际距离与续航一律由参考实现实测，不承诺固定数字。

参考实现必须测试至少四种状态：

| 测试状态 | 必须观察的指标 |
|---|---|
| Wi-Fi + ESP-NOW | 接收率、延迟 |
| Wi-Fi + BLE Scan | 扫描成功率 |
| Wi-Fi + BLE + ESP-NOW | 丢包率、延迟 |
| 上述无线组合 + 音频播放 | 音频卡顿、事件丢失 |

## 15. 测试向量（实测验证，必须逐字节复现）

以下五组向量用 Python（`hashlib` + `cryptography` + `cbor2`）实测生成并通过往返解密/验签验证。实现者必须先复现这五组向量，再谈互通。

公共输入：

```
DeviceKey : 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
home_id   : A0A1A2A3A4A5A6A7A8A9AAABACADAEAF
hub_node  : 246F28ABCDF0
dev_node  : 246F28ABCDEF
salt      : "AJP1-KDF-SALT-V1"
```

### 15.1 向量 1：上行 Data（跌倒确认）

```
HKDF Info : 414A503101A0A1A2A3A4A5A6A7A8A9AAABACADAEAF246F28ABCDF0246F28ABCDEF0000030000
HKDF PRK  : F9238517C8211FC82B535E19636BABEC8394E40E95AEAC6186C3699346755162
Key_Up    : C2952470AE9852ECD94057131AFB9448
CBOR fall : A40000010302A2000001185C0303 (14 bytes)
header    : 4A130E01246F28ABCDEF000300000080000E (18 bytes)
Nonce     : 246F28ABCDEF000300000080
ciphertext: 7C4CB93B70708C03F956F19507EE
tag       : 9789794164640896A2E298DB095D1363
full frame: 4A130E01246F28ABCDEF000300000080000E7C4CB93B70708C03F956F19507EE9789794164640896A2E298DB095D1363 (48 bytes)
```

说明：`boot=3`、`seq=128`、`key_epoch=0`、方向上行；帧头 `0x13` = v1 + Data，flags `0x0E` = 常电、L3、需 ACK、上行。

### 15.2 向量 2：下行 ACK（STORED，新布局）

```
HKDF Info : 414A503101A0A1A2A3A4A5A6A7A8A9AAABACADAEAF246F28ABCDF0246F28ABCDEF0100070000
HKDF PRK  : F9238517C8211FC82B535E19636BABEC8394E40E95AEAC6186C3699346755162
Key_Down  : 988428239AA4ADA862624107B08E2C0B
ACK payload: 00000080000301000000 (ack_seq=128, ack_boot=3, STORED, err=0x00, ch=0, no cmd)
header    : 4A141601246F28ABCDEF00070000002A000A (18 bytes)
Nonce     : 246F28ABCDEF00070000002A
ciphertext: E19FFF4A3ECE36168BAD
tag       : BEFABA7E6312926621759D28C9713935
full frame: 4A141601246F28ABCDEF00070000002A000AE19FFF4A3ECE36168BADBEFABA7E6312926621759D28C9713935 (44 bytes)
```

说明：`hub_boot=7`、`hub_seq=42`、方向下行；帧头 `0x14` = v1 + ACK，flags `0x16` = 常电、L3、无需 ACK、下行。注意上下行 PRK 相同（同一把 DeviceKey、同一 Salt），会话密钥因 Info 中的方向位不同而不同。v0.4.1 在 ACK 载荷中加了 `ack_boot`（2B）与 `error_code`（1B），固定部分由 7 字节变为 10 字节。

### 15.3 向量 3：信标 Ed25519 签名（L1，带紧凑证书）

```
CA Ed25519 pubkey : D759793BBC13A2819A827C76ADB6FBA8A49AEE007F49F2D0992D99B825AD2C48
hub Ed25519 pubkey: 29ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD7
cert (116B): 43430129ACBAE141BCCAF0B22E1A94D34D0BC7361E526D0BFE12C89794BC9322966DD70600000001000000000000000170000000B44A0F031C339D47B644F7C492E55546DBBC3D43E13B7607756CC4049E226BF47DC5253A1B002D0FAEF8AD6C55397406EB108D05B730955A833BD931070B970C
header    : 4A100001246F28ABCDF00007000003E80077 (18 bytes, len=119 = 3 载荷 + 116 证书)
signature : CA02A8DCA5ABDB9346604527C7B614F9AA3B15CA7BF63647CD841B5632075AB95B9A68848369F29556BFED17C39D958B9DB153C203E39D84D38DFBFF56CA3D06
beacon total: 201 bytes (18 帧头 + 3 载荷 + 116 证书 + 64 签名)
```

说明：CA 种子 `44..44`、音箱身份密钥种子 `20..3F`；证书体 `CC || 01 || hub_pubkey || 06 || model 1 || serial 1 || expiry 0x70000000` + CA 签名；`hub_boot=7`、`beacon_seq=1000`、`channel=6`、`pair_window=0`、`cap=0x07`；signed data = 完整帧头（18B）|| 载荷（3B）|| 证书（116B）。验证顺序：先用预置 Root CA 公钥验证书链，再用证书里的音箱公钥验证信标签名，再校验 `declared_channel == 实际接收信道` 与 `(hub_boot, beacon_seq)` 单调递增。

### 15.4 向量 4：Pair_Finish 握手密钥派生与校验（L1 路径）

公共输入（本向量专用）：设备临时私钥 `11..11`、音箱临时私钥 `22..22`、设备随机数 `AA..AA`（16B）、音箱随机数 `BB..BB`（16B）、设备身份密钥种子 `55..55`、CA 种子 `44..44`、音箱身份密钥种子 `20..3F`（与向量 3 同一把）。

```
X25519 shared : 9E004098EFC091D4EC2663B4E9F5CFD4D7064571690B4BEA97AB146AB9F35056
transcript hash: 67A8B782E6D45866B448DD436C0C226044543F1CF550DA856A5459D9E72DA947
K_handshake   : 7B86D1881738748A1D0A16DC923052F6
FK_dev        : 1041F32904FE2342BC23763D7BE8E649
FK_hub        : DA67E3FB2D847D051E0F2CB44172313C
Finished_dev  : 6838386F0B75E52DD3D0B4DD5E452406
Finished_hub  : ED1F8B04FC18811B219094B8E2C1B5E1
DeviceKey     : 927F6DB564A15DC42EDE29FB931D0D8E694690A2906F7B435EE7FAA1E6E46B22
M3 (Finish_Dev, 114B): 4A120001246F28ABCDEF00000000000000508CC611EC272EFCDBB26EA80C4B85B5A3B97E82AC20A26756ADD951CDC05A99FEDD4734A96D7461ECC66287A0D50A3DA3571D53EA507F64BDD1BDA91CA1DC0102E91364B3C28E7FBF90DD94BEA599427AB1E3368877F80110C3B3CCF9BA84F282
M4 (Finish_Hub, 74B): 4A121001246F28ABCDEF0000000000010028D1C4C2545EB555C7BB320A9FD0FE58A792C1CDA34E86CE922A785BCC5A07506D7CC04920C509E42026AC85E5E53D27D07629D2C3EAE417FE
```

说明：M1 = 设备临时公钥 + 设备随机数 + 级别 1；M1b = 设备紧凑证书；M2_fields = 音箱临时公钥 + 音箱随机数 + 音箱公钥；M2b = 音箱紧凑证书（与向量 3 相同）；transcript = M1 || M1b || M2_fields || M2b。M3 载荷 = `Finished_dev`（16B）+ 设备 Auth 签名（64B），用 `K_handshake` 加密，Nonce 取帧头 `peer_id || boot || seq`（seq=0）；M4 载荷 = `home_id` + `dev_node_id` + `key_epoch=0` + `Finished_hub`（16B），同样加密（seq=1）。DeviceKey 在 M4 之后由双方分别算出。SPAKE2+ 原语测试向量见 RFC 9383 附录 A。

### 15.5 向量 5：1 跳 Relay 封装帧

公共输入（本向量专用）：中继 DeviceKey `33..33`、中继 node_id `246F28ABCD01`、中继 boot=5、中继 seq=77；内层帧 = 向量 1 的完整 48 字节帧。

```
relay Key_Up : D56356933693E459F7BAEC0F40092047
outer header : 4A160E01246F28ABCD0100050000004D0030 (18 bytes, type=6, ttl=1, len=48)
outer frame  : 4A160E01246F28ABCD0100050000004D003087FD7F9D4862F37CED97E789235450A962623649837402C70C8190ED0C7AF3D5C702B05E495E14F547E814EE779EB84A0B1DABA76C00C980A1061DE38449CB1B (82 bytes)
```

说明：外层用中继的会话密钥加密整个内层原始帧（48B），Nonce = `relay_node_id || relay_boot || relay_seq`；解密外层后必须得到与向量 1 逐字节相同的内层帧，再解密内层得到同一 CBOR 载荷。中继收到 type=6 的帧必须丢弃（禁止二次中继）。

### 15.6 失败场景向量（预期处理）

测试向量必须覆盖失败场景，而不仅仅是成功场景：

| 失败场景 | 输入 | 预期处理 |
|---|---|---|
| Tag 被篡改 | 向量 1 整帧末字节取反 | AEAD 验签失败 → 整包丢弃并计数，不回 ACK（已实测：`InvalidTag`） |
| 错误 Nonce | 向量 1 用 `seq=129` 的 Nonce 解密 | 验签失败 → 丢弃并计数 |
| 旧 `boot` | `boot` 小于已接受值 | 拒绝（错误码 `0x08` BOOT_ROLLBACK_OR_EXHAUSTED），通知设备重新配对 |
| 重复 `seq` | 同一 `(node_id, boot, seq)` 第二次到达 | 幂等丢弃并计数，不重复执行命令 |
| 错误证书 | M1b 证书 CA 签名无效 | 配对失败，`Pair_Error 0x01` |
| 错误 PAKE 口令 | L2 SPAKE2+ 三次失败 | 关闭配对窗口并持久化锁定（见 7.2 节） |
| 错误信标签名 | 向量 3 签名任一字节取反 | 信标丢弃，不进入发现流程 |

## 16. 与主协议 v0.3.2 的关系

本规范取代 v0.3.2 第 5、7、13 节中与之冲突的内容，具体取代项：

| 事项 | v0.3.2 | v0.4-draft | 本规范（v0.4.1） |
|---|---|---|---|
| 帧头 `src` | 发送方 MAC | `peer_id`：业务对端设备 `node_id`（见 2.1 节） | 不变 |
| `boot_count` 存放 | 双槽配对结构内 | 全局独立 NVS 键 + RTC 镜像（见 4.1 节） | 不变，补四级威胁模型与复位/边界规则 |
| `key_epoch` | 已砍掉 | 配对世代计数，存配对记录、进 HKDF Info（见 3.3 节） | 不变，补进双槽表与 M4 下发 |
| HKDF Info 长度 | — | 正文写 40 字节，实为 38 | **38 字节**（见 3.2 节） |
| AEAD 算法 | AES-128-CCM 或 AES-128-GCM | **AES-128-GCM 唯一**（见 3.4 节） | 不变 |
| 信标认证 | 音箱 Ed25519 签名（未规定覆盖字段） | 签名覆盖字段 + 三项校验（见第 5 节） | **信标带音箱凭证**（L1 证书 116B / L2-L3 公钥 32B）；签名覆盖完整帧头 + 载荷 + 凭证；`len` 规则写死 |
| 配对分级 | 两级（商业 / DIY） | 三级（L1 商业 / L2 人工确认 / L3 开发者模式）（见 7.1 节） | 不变 |
| 配对握手 | — | 四步握手，Finished 密钥未定义 | **7.4 节完整定义密钥派生**：K_handshake、FK、DeviceKey、Device_Auth 签名、M2b 音箱证书、SPAKE2+ 冻结细节 |
| CBOR 顶层键 | `0:v、1:id、2:type、3:event、4:data、5:level、6:cap` | 去掉 `v`、`id`：`0:type、1:event、2:data、3:level、4:cap`（见 8.1 节） | 不变 |
| CBOR Registry | — | 字段表 0–22，全事件映射不全 | **补键 23–25、删重复键 12、全 29 事件字段表、cap map 内部字段、schema_version、单编码铁律**（见 8.3 节） |
| ACK | — | ack_seq + status + new_channel + pending_cmd | **加 ack_boot（2B）与 error_code（1B）**；全局错误码表（见第 9 节） |
| `missed` 事件 | 设备必填 `planned_time`、`tz_offset` | 仅网关生成，设备不得发送（见 8.5 节） | 不变 |
| BLE 信道表述 | “天生落在 Wi-Fi 缝隙里” | 存在重叠与邻信道干扰；AFH 只针对连接数据信道（见第 5 节） | 不变 |
| 中继 | 封装式，原始帧不动（未定义外层细节） | 帧类型 6 + 外层认证 8 项 + 对称下行中继（见第 11 节） | **重放统一**（最高序号 + 64 位滑动窗口位图 + 持久化）；v1 只 1 跳、ttl 恒 1、禁二次中继；message_id 进 `key_epoch` |
| 重连 | Class B 统一走 1–13 信道 Probe | 按传输拆开四张表（见第 10 节） | 不变 |
| 吊销 | 待讨论 | 本地吊销 + 全局 CRL（见第 13 节） | **CRL 可独立更新，更新后立即检查已配对设备** |
| 取消权限 | 未定义 | 四级授权 + 铁律（见第 12 节） | **改名**：`severity_level` 与 `AUTH_DEVICE/USER/FAMILY/ADMIN`；`correlation_id` 完整形式统一 |
| 测试向量 | — | 3 组 | **5 组**（+ 握手、+ 中继）+ 失败场景（见第 15 节） |

P1 遗留项（不进本规范，留给主协议/网关规范/参考实现规范）：HAL 安全存储实现（Flash Encryption、Secure Boot、密钥存储、调试接口保护）；C3 WakeNet 表述以指定 ESP-IDF/ESP-SR 版本与真实编译为准；资源预算明确为协议组件增量；ESP-NOW Peer 发送完成回调、队列超时、删除条件与拥塞策略；Wi-Fi 换信道超时与恢复策略；P0 队列容量、单设备配额、过期时间、Flash 磨损与满载策略；HA 设备移除、实体清理、网关离线、HA 重启恢复流程；OTA 固件签名算法、版本防回滚、更新失败恢复机制；网关最大同时在线设备数、每秒最大广播包数、紧急事件最大并发数、单设备最大事件频率、广播拥塞降级策略。

## 附录 A：帧类型与 Registry 速查

| ver_type 低 4 位 | 帧 | 载荷 | 加密 |
|---|---|---|---|
| 0 | Beacon | channel + pair_window + cap（3B）+ 音箱凭证（L1 证书 116B / L2-L3 公钥 32B）+ Ed25519 签名（64B） | 签名覆盖完整帧头 + 载荷 + 凭证，不加密 |
| 1 | Discover | CBOR `{type, model, fw, cap}` | 明文 |
| 2 | Pair | 子类型 + 握手消息（Hello/Cert/Auth/Hub_Cert/Finish/Error） | Hello/Cert/Auth/Hub_Cert/Error 明文（无 Tag）；仅 Finish 用 K_handshake AEAD 加密 |
| 3 | Data | CBOR（Registry 见第 8 节） | AES-128-GCM |
| 4 | ACK | ack_seq + ack_boot + status + error_code + new_channel + pending_cmd | AES-128-GCM |
| 5 | Probe | target_hub_node_id + probe_seq | AES-128-GCM |
| 6 | Relay | 内层原始帧原样 | 外层 AES-128-GCM |

---

*版本：v0.4.1（2026-12-05）。主协议：适老化设备开放协议 v0.3.2。下一步：送两轮评审复核 v0.4.1，复核通过后冻结为 v0.4，再进入 ESP32-C3 + ESP32-S3 端到端原型（雷达模拟设备 + 音箱网关 + 跌倒告警链路）。*
