这版 v0.3.2 相比上一版有实质性进步。Muse 不只是补充了安全条款，而是开始把协议拆成可实现的工程系统：设备协议核心与传输解耦、ESP-NOW 广播优先、BLE 作为低功耗传输、独立设备密钥、网关本地自治、关键事件持久化，以及 HA 分阶段接入，这些方向我都赞同。

但我不建议现在就把它定为 v1.0 或直接进入大规模固件开发。**它已经从“架构方向有明显缺陷”进入“整体架构基本成立，但密码学计数器、无线链路、配对状态机和消息定义仍有若干硬伤”的阶段。**

我会把问题分成三类：

- **P0：必须修改。** 当前描述可能导致安全失效、设备失联或协议无法互通。
- **P1：开发前必须明确。** 不一定推翻架构，但不写清楚就会出现不同开发者各自实现、互相不兼容。
- **P2：可以留给参考实现验证。** 不应在标准中提前承诺未经测试的性能。

下面是我对这份整改稿的独立复核。评审依据是你本条提供的 v0.3.2 全文；我会区分协议文本中已经明确的内容和我指出的工程风险。

## **一、先说结论：有 7 个问题需要优先修正**

**整体评审**

有条件通过

# **基本成立**

总体分层、网关定位、传输分工

# **7 项**

需要优先修改的关键问题

**我的判断：** 可以保留 v0.3.2 的总体架构，但还不能把它当作完整的协议实现规范。

### **P0-1：boot + seq 的 Nonce 设计仍然缺少可靠的防回滚机制**

这是我认为当前最需要认真处理的问题。

Muse 现在采用：

```
Nonce = src(6B) || boot(2B) || seq(4B)

SessionKey_Up =
HKDF-SHA256(DeviceKey, "up" || device_boot)

SessionKey_Down =
HKDF-SHA256(DeviceKey, "down" || hub_boot)
```

这个设计的基本思路是正确的：上下行使用不同密钥，重启后派生新会话密钥，避免每次重启都进行一次交互式密钥协商。

但是，它有三个没有解决的问题。

**问题 A：boot 计数器回滚。**

假设某个传感器当前：

```
boot = 100
seq  = 500
```

它使用这一组参数发送过消息。

后来设备重启，正常情况下 boot 应该变成 101。

但如果发生以下情况：

- NVS 写入中断；
- Flash 恢复了旧备份；
- 固件升级或恢复过程覆盖了计数器；
- 计数器更新失败但设备仍继续发包；

设备就可能重新使用 boot=100，甚至重新从 seq=0 开始。

这就会造成相同密钥、相同 Nonce 被重复使用。

**问题 B：16 位 boot 最终仍然会回绕。**

每天一次冷启动可以使用约 179 年，这个估算没有问题，但协议标准不能把「大概率用不到」当成安全机制。

**问题 C：网关侧 hub_boot 也必须有同样的持久化要求。**

现在文本对设备端 boot_count 写得比较详细，但音箱端 hub_boot 的持久化、恢复、回滚保护没有给出同样严格的实现规则。

我的建议：

1. boot 使用至少 32 位计数器，最好将设备身份与计数器生命周期绑定。
2. 只有在新 boot 值已经可靠提交之后，设备才允许使用该 boot 发送加密报文。
3. 如果计数器读取、提交或完整性校验失败，设备进入安全故障状态，不允许继续使用可能重复的 Nonce。
4. 定义计数器达到上限前的重新配对或密钥更新机制，禁止静默回绕。
5. 网关端也采用同样的单调计数保护。
6. 明确规定固件恢复、配对回滚、恢复出厂设置、设备更换主板时，boot 如何处理。

还有一个重要细节：建议使用明确的 HKDF 参数定义，而不是只写一个公式。

例如：

```
KDF:
  HKDF-SHA256

Salt:
  协议规定的固定域分离值

Info:
  protocol_id
  protocol_version
  home_id
  hub_id
  device_node_id
  direction
  boot_counter
  key_epoch

Output:
  16 bytes AES-128 key
```

这里的 `key_epoch` 不一定要作为每包字段传输，但必须定义其生命周期，不能仅仅因为当前 boot 计数器存在，就认为永远不需要密钥更新。

**建议：P0，必须修改。**

### **P0-2：DIY 设备的 TOFU 配对不能被称为可靠的身份认证**

Muse 把配对分成商业认证和 DIY 两级，这是一个很好的设计。

但 DIY 级别存在一个漏洞：

```
X25519
+
物理按键授权
+
可选短码
+
开发者模式允许纯按键 TOFU
```

问题在于：

**物理按键只能证明有人允许配对，不能证明对方就是正确的音箱。**

举个例子：

1. 老人按下传感器配对键。
2. 附近存在一个伪造的音箱。
3. 伪造音箱也发出配对广播。
4. 传感器与伪造音箱完成 X25519 协商。
5. 传感器把伪造音箱的公钥保存为可信公钥。

此时设备确实完成了加密通信，但它可能正在与错误的设备通信。

TOFU 只能表示首次信任，不等于首次身份经过可信验证。

我建议把配对安全级别明确分成三档：

| 级别       | 配对方式                    | 安全定位   |
| -------- | ----------------------- | ------ |
| L1 商业认证  | Ed25519 证书链 + X25519    | 正式商用   |
| L2 人工确认  | X25519 + 短码 PAKE + 物理授权 | 推荐 DIY |
| L3 开发者模式 | X25519 + 物理授权 + TOFU    | 仅限实验   |

特别是 L2，建议采用 SPAKE2+ 等 PAKE 机制，并定义：

- 短码由谁产生；
- 短码通过什么可信渠道传递；
- 错误输入次数限制；
- 配对失败后的锁定时间；
- 握手 transcript 如何认证；
- Finished 消息如何验证。

另外，X25519 密钥协商之后，必须明确使用 Ed25519 对哪些握手内容签名或认证。不能只写「证书验证 + Finished」，应明确包含双方临时公钥、随机数、设备身份、网关身份、协议版本、算法套件和角色信息。

**建议：P0，必须修改。**

### **P0-3：BLE、Wi-Fi、ESP-NOW 共存问题比文本描述的更严重**

Muse 已经意识到 ESP32-S3 只有一套 2.4GHz 射频，这是正确的。

但目前方案仍然把下面几个功能放在同一颗 S3 上：

- Wi-Fi STA；
- ESP-NOW 接收；
- BLE 扫描；
- BLE 广播；
- 语音唤醒；
- 音频播放；
- 本地自动化。

乐鑫官方共存文档明确说明，Wi-Fi 和 BLE 共用射频资源，通过时分复用运行。更重要的是，ESP32-S3 的共存能力表中，某些 BLE Scan 与 ESP-NOW RX 的组合属于性能不稳定场景。

[image](https://www.google.com/s2/favicons?domain=https://docs.espressif.com\&sz=32)

— ESP-IDF Programming Guide latest documentation+1



这意味着：

**不能仅凭 Wi-Fi 与 BLE 可以共存，就推导出 BLE 扫描、ESP-NOW 接收、语音处理能够同时稳定工作。**

特别是下面这个场景：

```
纽扣电池 BLE 设备
       ↓
市电设备 BLE 扫描
       ↓
市电设备转发 ESP-NOW
       ↓
音箱 S3 接收
```

中继设备本身就要在 BLE 接收和 ESP-NOW 发送之间切换；音箱还要同时处理其他无线业务。

此外，文本里还有一个技术性错误：

> BLE 广播信道 37、38、39 天生落在 Wi-Fi 信道 1/6/11 的缝隙里。

这不准确。BLE 三个广播信道并不是与 Wi-Fi 信道完全隔离的保护频段，它们与 Wi-Fi 频谱存在重叠或邻近干扰。

AFH（自适应跳频）主要针对 BLE 连接的数据通道，不能简单理解成它会自动把三个广播信道中被 Wi-Fi 占用的信道全部避开。

建议调整：

- 不把 BLE 扫描与 ESP-NOW 接收同时稳定运行作为默认前提。
- 中继设备采用明确的接收、缓存、转发时隙。
- 音箱对 BLE 扫描设置工作窗口，关键事件优先。
- 音频播放期间限制非必要 BLE 扫描。
- 设计一个单独的无线调度器，统一管理 ESP-NOW、BLE 和 Wi-Fi。
- 如果压力测试不通过，预留 C3 BLE 协处理器的方案应当提前进入硬件设计，而不是只作为以后补救。

我建议参考实现必须测试至少四种状态：

| 测试状态                  | 必须观察的指标   |
| --------------------- | --------- |
| Wi-Fi + ESP-NOW       | 接收率、延迟    |
| Wi-Fi + BLE Scan      | 扫描成功率     |
| Wi-Fi + BLE + ESP-NOW | 丢包率、延迟    |
| 上述无线组合 + 音频播放         | 音频卡顿、事件丢失 |

**建议：P0，必须修改架构约束；性能参数留给实测。**

### **P0-4：Class B 的 BLE 与 ESP-NOW 重连机制混在了一起**

第 6、7.3 节有一个比较明显的逻辑冲突。

第 6 节规定：

> 纽扣电池供电的 Class B 设备默认走 BLE 广播，不走 ESP-NOW。

但是第 7.3 节又规定：

> Class B 休眠设备在上次保存的信道发包，连续两次收不到 ACK 后，在 1–13 信道依次广播 Probe。

这其实是 ESP-NOW 的信道管理思路。

BLE 广播不需要像 ESP-NOW 那样指定 Wi-Fi 信道 1–13。BLE 的广播信道是自己的 37、38、39。

所以必须把重连机制拆开：

| 设备传输方式            | 正常发送           | 失联恢复          |
| ----------------- | -------------- | ------------- |
| Class B + ESP-NOW | 上次保存的 Wi-Fi 信道 | 扫描 ESP-NOW 信道 |
| Class B + BLE     | BLE 广播信道       | 重新扫描 BLE 广播   |
| Class A + ESP-NOW | 跟随音箱信道         | 信标与逐信道扫描      |
| Class A + BLE     | 周期扫描或常驻扫描      | 重新发现音箱或中继     |

还有一个问题：ESP-NOW 1–13 信道，每个只等待 20–30ms，不足以直接推导出整个恢复流程不到 400ms。无线初始化、切换信道、接收窗口和驱动调度都要计算进去。

**建议：P0，必须拆成不同传输适配器的重连状态机。**

### **P0-5：空中帧定义还没有达到可独立实现的程度**

这是当前文档最容易被忽略的问题。

Muse 已经提供了：

- 固定 18 字节帧头；
- CBOR 载荷；
- 字段编号；
- 一条雷达事件的完整报文示例。

但是这还不足以让两个互不认识的开发者实现出可以互通的设备。

目前 CBOR 规范只定义了：

```
0 v
1 id
2 type
3 event
4 data
5 level
6 cap
```

缺少的内容包括：

1. Beacon 信标的 CBOR 结构。
2. Discover 发现包结构。
3. Pair 配对握手报文结构。
4. ACK 报文结构。
5. Probe 探测报文结构。
6. heartbeat 心跳结构。
7. command_result 命令执行结果结构。
8. device_info 分包结构。
9. capability 内部字段编号。
10. 各设备事件的 data 子字段编号和枚举值。

比如：

```
{
  "type": "medbox",
  "event": "missed",
  "data": {
    "slot": 2,
    "planned_time": 1764931200,
    "tz_offset": 480
  }
}
```

网关如何知道 `planned_time` 对应哪个 CBOR 整数键？`tz_offset` 对应哪个键？

文档目前没有完整定义。

还有一处内部矛盾：

第 5.2 节规定：

```
未知键忽略
```

第 8.5 节又规定：

```
必填字段缺失，整包丢弃
```

这两者需要明确优先级，尤其是新版本设备发送旧版本网关不认识的必填字段时怎么处理。

我建议建立一个独立的《CBOR 空中消息规范》，至少包含：

- 每个消息类型的完整字段表；
- 每个字段的编号、数据类型、取值范围；
- 必填与可选约束；
- 所有枚举定义；
- 确定性编码规则；
- 非法字段处理规则；
- 最大长度与嵌套深度；
- 各消息的十六进制示例；
- 至少一组完整的 AEAD 加密测试向量。

另外还有一个细节：文档说 `src` 是网关分配的 `node_id`，但完整报文示例又使用设备 MAC 地址 `24:6F:28:AB:CD:EF`。应明确这是演示时恰好相同，还是 node_id 就由 MAC 派生。建议不要把链路 MAC 当成稳定的设备身份。

**建议：P0，必须补齐协议定义。**

### **P0-6：事件中继的认证和防重放还不完整**

中继设计本身我赞同：

```
原始事件帧
   ↓
保持原始 AEAD 数据不变
   ↓
中继封装
   ↓
中继自己的认证
   ↓
音箱解封装并验证
```

这样可以让音箱验证原始设备的身份，而不必完全信任中继。

但外层封装至少还要定义：

- 中继设备身份；
- 中继自己的消息序号；
- 中继时间或有效期；
- 原始帧完整内容的认证覆盖范围；
- 中继封装的 Nonce；
- 外层重放窗口；
- 多个中继重复转发时的去重规则；
- 中继节点被吊销后如何处理其转发的消息。

目前只写了「用中继设备密钥算」，这不是完整的密码学定义。

还有一点：中继节点不应该能够修改原始消息的优先级、设备身份、事件类型或原始序号。外层认证只能证明「谁转发了」，不能改变「谁产生了事件」。

**建议：P0，补充中继封装格式和验证规则。**

### **P0-7：SOS、跌倒等事件的取消与确认权限没有定义清楚**

事件生命周期的设计是很好的：

```
产生 → 确认 → 升级 → 取消/解除 → 归档
```

但对于适老化设备，取消权限必须非常谨慎。

例如：

- 老人按下 SOS 后，家属能否远程取消？
- 雷达检测到跌倒，音箱语音确认后，设备是否还要继续上报？
- 两个设备同时检测到跌倒，能否合并成一个事件？
- 家属取消 SOS 时，音箱离线怎么办？
- 一个普通设备是否可以发送 cancel，取消另一个设备产生的 L3 告警？

建议每个事件都必须有：

```
event_id
origin_device_id
event_type
created_at
current_status
severity
correlation_id
```

取消消息必须携带目标 `event_id`，并记录取消者身份、取消时间、取消原因和授权级别。

尤其要规定：**普通设备不能仅凭一个通用 cancel 消息取消其他设备产生的紧急告警。**

## **二、其他需要修订的 P1 问题**

这些问题不一定阻止整体架构成立，但必须在开发者开始独立实现前解决。

| 章节          | 问题                   | 我的建议                                          |
| ----------- | -------------------- | --------------------------------------------- |
| 3.1 HAL     | 安全存储没有具体实现           | 定义 Flash Encryption、Secure Boot、密钥存储与调试接口保护策略 |
| 3.2 硬件      | C3 支持轻量 WakeNet 的表述  | 以指定 ESP-IDF / ESP-SR 版本和真实编译测试为准，不作为基础协议能力    |
| 3.3 资源预算    | 50KB RAM、300KB Flash | 明确这是协议组件增量，不包含整个 ESP-IDF 基础系统                 |
| 4.1 BLE     | 255 字节扩展广播           | 明确采用哪种扩展广播配置、PHY 和控制器实现，并验证实际可用载荷             |
| 4.1 BLE     | 发射功率 RSSI 自适应        | 规定 RSSI 采样、调整阈值、调整周期和最大功率                     |
| 5.1 ESP-NOW | 16 槽 LRU Peer        | 定义发送完成回调、队列超时、Peer 删除条件和拥塞策略                  |
| 5.2 CBOR    | 完整字段映射不足             | 补齐全部消息类型及事件 data 的 CBOR Schema                |
| 5.3 信道管理    | Wi-Fi 换信道            | 定义外设未收到信标时的信道切换超时及恢复策略                        |
| 5.4 计数器     | 32 位 seq             | 定义达到最大值之前的停发、换钥和恢复机制                          |
| 7.5 配对回滚    | 双槽结构                 | 定义写入提交标记、CRC/MAC 校验、掉电恢复顺序                    |
| 8.3 心跳      | 电池状态与故障码             | 明确市电设备的 bat 字段如何表示，以及电池状态未知时如何表达              |
| 8.5 事件      | smoke/gas            | 明确数值单位、量程、报警阈值和故障语义                           |
| 8.6 命令      | 幂等性                  | 增加命令 ID、执行期限、重复命令处理及结果缓存                      |
| 9.1 ACK     | RECEIVED / STORED    | 定义 ACK 报文格式及不同优先级消息的停止重传条件                    |
| 9.3 队列      | P0 独立存储              | 明确容量、单设备配额、过期时间、Flash 磨损与满载策略                 |
| 11.2 云端     | home_id 派生           | 建议改成随机生成的 128 位家庭标识并持久化，避免直接暴露硬件身份            |
| 12 HA       | MQTT Discovery       | 增加设备移除、实体清理、网关离线、HA 重启恢复的完整流程                 |
| 15 OTA      | OTA 安全               | 明确固件签名算法、版本防回滚、更新失败恢复机制                       |

### **两个特别值得补充的技术细节**

**第一，ESP-NOW 的广播设计是正确的，但不能因此认为网关可以无限扩容。**

官方文档确认：总 Peer 数量为 20，原生加密 Peer 默认 7、最大 17，广播方式可以绕开单播 Peer 数量限制，但实际设备数量仍然受空中流量、冲突、处理能力和队列容量约束。

[image](https://www.google.com/s2/favicons?domain=https://documentation.espressif.com\&sz=32)

Espressif Documentation+1



所以，Muse 在 11.3 节增加 `max_devices`、`max_event_rate`、`max_queue_depth` 是非常必要的。还应当增加：

- 最大同时在线设备数；
- 每秒最大广播包数；
- 紧急事件最大并发数；
- 单个设备最大事件频率；
- 网关广播拥塞时的降级策略。

**第二，BLE 的扩展广播和 Coded PHY 不是纸面上不能实现，但必须固定开发环境。**

ESP-IDF 的 NimBLE 配置确实提供了 Coded PHY 和 Extended Advertising 相关选项，ESP32-C3、ESP32-S3 的配置文档均有对应内容。

[image](https://www.google.com/s2/favicons?domain=https://docs.espressif.com\&sz=32)

Espressif Systems+2



但这些功能是否启用、是否能按预期组合使用，仍取决于芯片、ESP-IDF 版本、NimBLE 配置和实际控制器行为。建议在协议参考实现中固定一个经过测试的 ESP-IDF 版本，而不是让开发者自行选择版本。

## **三、我认为 v0.3.2 中有五个设计应该保留，不要再反复推翻**

[ESP32-C3 SuperMini Dev Board – USB-C, WiFi + BLE5 | NZ Stock  – NZN Electronics](https://images.openai.com/static-rsc-4/7hk0z6oM8XKJ7_B34FDeCDuDzSGQjnGY_v7KPj1seYqsJcC-O8AhwjqnTSyDy7xjLYkrr2S48H-wDkMCL4Uy6kR9cdNh4mHXxI8y1VhYEC-QGSC2YcQwC2jQPskvpTzmG3Ufab1EqdHQiU3xSdPuCm92_uc34MMXW-18xsAdyUY?purpose=inline)

**1. 协议核心与传输层分离**

这是整个项目长期发展的基础。以后即使从 ESP32-C3 转到 Nordic、Linux 网关，也不应该重写设备事件模型。

[\[aigoni.th\] N8R2/N16R8 ESP32-S3 Dual Type-C Development Board บอร์ดขยาย Core Board สําหรับ Arduino | Shopee Thailand](https://images.openai.com/static-rsc-4/gYKL3-4qSigqmnqP9QNIbLL0xSdv_0jLoz__8WALVI84mz1JN2xiy1o_q2xit5JGCgg1Avixf8fISSDhZa4TynqandwM-nin_-jAuRyi1wl00hL0Xhz27_1fTbSq4aVmzFcYgDSqCWnE-nfJte-lODZAYzo79TiW_xn_I36UORg?purpose=inline)

**2. S3 音箱作为家庭本地网关**

音箱负责本地自动化、设备管理和外部接口，不把云服务作为运行前提。这与项目的离线优先目标一致。

[Wireless Door & Window Sensor | Disruptive Technologies](https://images.openai.com/static-rsc-4/55xQrvQRBwhJST0dIJ0yp6ZpBDy0sPl2s_ldpi54ojOPxUYET5vSIcV1RVTcKrwzmcd64HVytAtK_wzu3SJvA4jMkKFuEB6K3B4YSaPZCrMkhamp3s-8Zimrwz8K3vkNCrNbJFs-OtmuzOW4MQVVCcGj5AJ3ysCqIcCJ-b6F6Y4?purpose=inline)

**3. ESP-NOW 与 BLE 分工**

常电、小数据、低延迟设备优先 ESP-NOW；纽扣电池设备优先 BLE。不要强行让所有设备使用同一种无线技术。

[Home Assistant Yellow: The Future of Smart Home Automation](https://images.openai.com/static-rsc-4/1pR0_pB2hPL8nEtiN7EgQEqMx67noZaLeOzVAs4fcxS0mTHCyqZz66LgyOaP59Nu-nZ2_SF3TjihJAieweVLUI8wECQVUMK-KZjlm9VqhXaboWrI87sLRS_JOLL6at7rCm8XCAPhB1lT-vv5dbmhsBKRCzU2W2-9LiYTEAPmJHo?purpose=inline)

**4. 设备独立密钥**

每个设备拥有独立密钥，支持独立吊销。这个原则必须保留，不能退回全网共享密钥。

[Boton De Panico SOS Inalambrico 433MHz Compatible Tuya Smart Alarmas Residenciales Adulto Mayor | Precio y Oferta Uruguay | MercadoLider | Comprar en MercadoLider Uruguay](https://images.openai.com/static-rsc-4/csydYeuo9-IO6-ukL0SonOKVHOD4MJdLvZnE_wi0QM-hMcXB2AcfIVCMIDLCW3Q0sCXwX783ZtQaZ07UTkuWPQ4oioY-Thsw8E974LPAcsHyy8Lt2AMSNPPwEoisoJN9eU0rgFxE0dxqkpt8q1JDiI8uBhRwNeuIyrfyx1-23-c?purpose=inline)

**5. 设备本地保护**

音箱故障、路由器断网、云服务停服，都不应该导致 SOS、烟雾报警器、漏气报警器失去本地报警能力。

## **四、我建议再做一次架构收敛：不要让第一代产品同时承担所有功能**

这里我想从项目落地角度提出一个建议。

目前 v0.3.2 已经同时涉及：

- ESP-NOW；
- BLE 扩展广播；
- BLE Coded PHY；
- BLE 中继；
- MQTT；
- Home Assistant；
- 语音唤醒；
- 音频播放；
- 证书体系；
- PAKE 配对；
- 事件持久化；
- 多网关预留；
- OTA；
- Matter；
- Zigbee。

对于一个由社区开发者参与的开放协议来说，这个范围有点大。

我建议明确三个开发阶段。

**阶段一：最小可用协议**

优先开发

目标：先证明一套协议可以可靠工作。

- ESP32-C3 设备端。
- ESP32-S3 音箱网关。
- ESP-NOW 广播。
- AES-128-GCM 或 CCM，先固定一种。
- 认证配对与设备独立密钥。
- 基本 CBOR 消息。
- 心跳、ACK、事件持久化。
- 本地自动化。
- MQTT Discovery。

**阶段二：低功耗设备扩展**

目标：解决纽扣电池和复杂家庭环境。

- BLE 扩展广播。
- BLE Coded PHY。
- Class B 定时唤醒。
- BLE 接收窗和 ACK。
- 中继机制。
- ESP-NOW 与 BLE 跨传输去重。
- 功耗、距离、丢包率实测。

**阶段三：生态扩展**

目标：形成真正的开放设备生态。

- HA 专用集成。
- 云端增强。
- 多网关。
- OTA。
- Zigbee / Thread 适配。
- Matter 兼容。
- 多厂商认证和兼容性测试。

这样有一个很大的好处：即使 BLE 中继暂时做不出来，也不会阻止第一批雷达、SOS 按钮、灯和药箱进入实际家庭测试。

## **五、下一版应该补充的文档**

我建议不要再把所有内容继续塞进一份主协议。主协议应该保持稳定，详细技术规范拆开管理。

| 文档      | 主要内容                  | 优先级 |
| ------- | --------------------- | --- |
| 主协议     | 架构、设备分类、消息语义、传输选择     | 高   |
| 安全规范    | 身份、配对、密钥、Nonce、防重放、吊销 | 最高  |
| 空中帧规范   | 二进制帧、CBOR Schema、报文示例 | 最高  |
| 传输规范    | ESP-NOW、BLE、信道、重连、中继  | 最高  |
| 网关规范    | 本地自动化、MQTT、HA、持久化     | 高   |
| 参考实现规范  | ESP-IDF 版本、芯片配置、测试向量  | 高   |
| 兼容性测试规范 | 设备接入、异常测试、性能测试        | 高   |

尤其是安全规范，应该先于正式固件开发冻结。

## **六、最终评审意见**

我的最终结论是：

**v0.3.2 可以作为架构基线保留，但不能直接作为开发者实现标准。**

Muse 已经解决了上一次评审中相当一部分问题，尤其是：

- 传输与协议核心解耦；
- ESP-NOW Peer 限制；
- 上下行独立密钥；
- BLE 低功耗设备路线；
- 设备状态机；
- MQTT 与 HA 的边界；
- 关键事件持久化；
- 本地保护机制。

但还有三个方面必须真正做到位：

1. **安全设计必须达到密码学可验证程度。** 不能只写算法名称和公式，要有完整握手协议、计数器防回滚、Nonce 生命周期和测试向量。
2. **无线设计必须达到硬件可实现程度。** 不能把 BLE、ESP-NOW、Wi-Fi 的共存能力建立在理论推导上，必须明确不同芯片、不同无线组合的工作限制。
3. **消息设计必须达到开发者可互操作程度。** 两个不同开发者根据同一份文档实现的设备，应该能够直接发现、配对、加密通信、确认事件和恢复连接，不需要私下协调字段含义。

我建议下一步直接做一份 **v0.3.3 技术修订清单**，只修改以上 P0 和 P1 项，不再推翻已经成立的架构。然后用 ESP32-C3 + ESP32-S3 做第一个端到端原型：一个雷达模拟设备、一台音箱网关、一条完整的跌倒告警链路。

在我看来，这比继续增加设备类型或生态接口更重要。因为一旦这条链路经过断电、断网、无线干扰、重启、重复报文和密钥恢复测试，这个协议才真正开始从设计文档变成可用的工程标准。