# 适老化设备开放协议（AJP1）

**AJP1** 是一套面向适老化智能设备的开放协议：以老人音箱为核心网关，连接跌倒检测雷达、智能药箱、门磁、烟感等设备，让不同厂商的设备能发现、配对、加密通信、确认事件并恢复连接——不需要买额外的网关盒子，不依赖云端也能本地告警。

> 状态：协议设计中，**先打磨框架再动工**（磨刀不误砍柴工）。参考实现尚未开始；当前工作是把规范磨到两个互不认识的开发者照着写就能互通的程度。

## 当前版本（以这两个为准）

| 文档 | 版本 | 状态 |
|---|---|---|
| 主协议 | [v0.3.4](protocol/ajp1-main-v0.3.4.md) | 当前版 |
| 安全与线级协议规范 | [v0.4.3](wire/ajp1-wire-v0.4.3.md) | 当前版（v0.4.2 已被取代） |

- **主协议 v0.3.4**：架构、设备分级、消息模型、HA 对接、可靠投递、事件生命周期。
- **线级规范 v0.4.3**：空中帧格式、密钥派生、配对握手、CBOR Registry、测试向量。凡涉及空中帧格式、密钥派生、配对握手、CBOR 编号之处，**以线级规范为准**；与主协议冲突时，以线级规范为准。

历史版本保留在 `protocol/` 与 `wire/` 目录中，仅供追溯。

### 直接阅读链接（给不能递归展开仓库的工具用）

- 主协议 v0.3.4：https://github.com/25283531/aging-device-open-protocol/blob/master/protocol/ajp1-main-v0.3.4.md
- 线级规范 v0.4.3：https://github.com/25283531/aging-device-open-protocol/blob/master/wire/ajp1-wire-v0.4.3.md
- ChatGPT 对 v0.4.1 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/chatgpt-v0.4.1-review.md
- Gemini 对 v0.4.1 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/gemini-v0.4.1-review.md
- DeepSeek 对 v0.4.1 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/deepseek-v0.4.1-review.md
- 测试向量验证脚本：https://github.com/25283531/aging-device-open-protocol/blob/master/tools/verify_vectors.py

## 架构一句话

两层：**ESP-NOW（设备 ↔ 音箱）+ MQTT（音箱 ↔ 云端/手机）**；音箱本身就是网关（broker 放云端，本地控制不走 broker，断网不断联）。HA 核心塞不进音箱，走「HA 来用我们的设备」（MQTT Discovery）。协议不只为 ESP32 设计——数据模型、通信协议、传输、网关接口四层分离。

冻结项：AES-128-GCM（唯一 AEAD）、HKDF-SHA256、Ed25519、确定性 CBOR（RFC 8949）、SPAKE2+（RFC 9383）。线级规范第 15 节有 7 组 Python 实测的十六进制测试向量（握手、中继、Rekey、失败场景），实现者必须先复现向量再谈互通；验证脚本随仓库发布：

```bash
pip install cbor2 cryptography
python3 tools/verify_vectors.py   # 退出码 0 = V1–V7 全部逐字节复现
```

## 评审历史

本协议由 ChatGPT、Gemini 与 DeepSeek 三方交叉评审打磨，每一版的评审原文都在 [`reviews/`](reviews/)：

| 版本 | ChatGPT | Gemini | DeepSeek |
|---|---|---|---|
| 主协议 v0.2 | [chatgpt-v0.2-review.md](reviews/chatgpt-v0.2-review.md) | [gemini-v0.2-review.md](reviews/gemini-v0.2-review.md) | — |
| 主协议 v0.3 | [chatgpt-v0.3-review.md](reviews/chatgpt-v0.3-review.md) | [gemini-v0.3-review.md](reviews/gemini-v0.3-review.md) | — |
| 主协议 v0.3.1 | [chatgpt-v0.3.1-review.md](reviews/chatgpt-v0.3.1-review.md) | [gemini-v0.3.1-review.md](reviews/gemini-v0.3.1-review.md) | — |
| 主协议 v0.3.2 | [chatgpt-v0.3.2-review.md](reviews/chatgpt-v0.3.2-review.md) | [gemini-v0.3.2-review.md](reviews/gemini-v0.3.2-review.md) | — |
| 线级规范 v0.4-draft | [chatgpt-v0.4-draft-review.md](reviews/chatgpt-v0.4-draft-review.md) | [gemini-v0.4-draft-review.md](reviews/gemini-v0.4-draft-review.md) | — |
| 线级规范 v0.4.1 | [chatgpt-v0.4.1-review.md](reviews/chatgpt-v0.4.1-review.md) | [gemini-v0.4.1-review.md](reviews/gemini-v0.4.1-review.md) | [deepseek-v0.4.1-review.md](reviews/deepseek-v0.4.1-review.md) |

最新一轮（v0.4.1 评审）共识：架构通过，仍不能冻结；9 + 3 个 P0 全部修进 v0.4.2（Pair 子类型字节、规范化 transcript、SPAKE2+ 65 字节非压缩点、L2/L3 的 M3 格式、证书 `expiry` 与离线时间冲突、Schema 协商闭环、`event_id`/`correlation` 统一、`boot`/`seq` 生命周期、测试向量 4 补全、主协议 `home_id` 冲突），并同步发布主协议 v0.3.3。**两人分歧已裁决**：SPAKE2+ 点编码按 RFC 9383 附录 C 实测为 65 字节非压缩格式（ChatGPT 的 33 字节是把 M/N 点生成种子误当成握手点编码）；`correlation` 按 ChatGPT 的 6 字节方案（`hub_boot || hub_seq`）。

DeepSeek 的第三方评审（8 个 P0 + 12 个 P1）是三份里唯一跑过向量的一份：V1/V2/V3/V5 逐字节复现成功，V4 下游全对，但 Transcript_Hash 枚举 217,728 种合理解释全部不命中（v0.4.1 的 transcript 定义未固定前像）。他 8 个 P0 对 v0.4.2 的核对结果：P0-2（transcript 不可复现）与 P0-3（L2 零向量）已被 v0.4.2 关掉；P0-6（伪造 Pair_Error 锁死配对窗口）与 P0-8（缺批量换钥 Rekey）未关；其余 4 个只关一半。按这份清单修订的 v0.4.3 已发布（证书加 `not_before`、下行命令 Registry 0x40–0x45、Rekey 命令 0x45、Pair_Error 防伪造锁死、测试向量 7 组），并同步发布主协议 v0.3.4。**DeepSeek 与 ChatGPT 的分歧已裁决**：ACK 不需要加 `key_epoch`（重配后 DeviceKey 变了，旧 ACK 必然 AEAD 失败，唯一性由密码学提供）。

## 待决问题

- **v0.4.3 冻结与否**：v0.4.3 已按 DeepSeek 清单修订完，当前正待三方对 v0.4.3 的复核（DeepSeek 有 GitHub 权限，可直接读仓库复核）。**在他们明确回复“可以冻结”之前，不冻结。** 冻结判据按 DeepSeek 的提议走机械验收：① V1–V7 由 `tools/verify_vectors.py` 独立逐字节复现；② 失败向量（错签、错 Nonce、旧 boot、重复 seq、错证书、错口令、错 CRL generation）每组给出预期处理 + 预期错误码 + 预期是否回 ACK；③ 交叉实现（Python 生成帧由 ESP32 解、反之亦然）作为冻结前置条件。
- **主协议是否冻结**：v0.3.4 已同步线级规范 v0.4.3 的全部冲突点；同上，等 v0.4.3 复核结果再定。
- **CBOR Registry 是否拆独立文档**：两轮分歧，Gemini 维持不拆（单文件闭环查阅效率高），ChatGPT 上一轮曾建议拆；v0.4.3 维持不拆。
- 协议正式名（工作名：AJP1 / 适老化设备开放协议）。
- **参考实现**：冻结后进入 ESP32-C3（设备端）+ ESP32-S3（音箱网关）最小闭环原型验证；测试向量必须覆盖失败场景（错误签名、错误 Nonce、旧 boot、重复 seq、错误证书、错误 PAKE 口令）。

## 如何评审

1. 先读 [线级规范 v0.4.3](wire/ajp1-wire-v0.4.3.md)，再读 [主协议 v0.3.4](protocol/ajp1-main-v0.3.4.md)。
2. 先跑 `python3 tools/verify_vectors.py`，确认 V1–V7 逐字节复现；再按评审标准检查。
3. 评审标准：**两个独立开发者能否仅凭规范实现并互通**——配对握手、密钥派生、帧格式、CBOR Registry 四个基础部分是否达到真正可互操作的程度。
4. 指出的问题请按 P0（导致认证失效、密钥无法正确派生、实现不兼容、异常无法恢复）/ P1（实现二义性）分级，并给出可执行的修改方案；不要建议推倒重写或直接开始写代码。

## 许可

本文档采用 [CC BY 4.0](LICENSE) 许可。

---

*发起：张晓辉（平顶山）。背景：以老人音箱为核心，扩展雷达监测、智能家居、智能药箱等全套适老化设备，吸引开发者共同制定标准。*
