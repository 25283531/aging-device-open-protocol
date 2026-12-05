# 适老化设备开放协议（AJP1）

**AJP1** 是一套面向适老化智能设备的开放协议：以老人音箱为核心网关，连接跌倒检测雷达、智能药箱、门磁、烟感等设备，让不同厂商的设备能发现、配对、加密通信、确认事件并恢复连接——不需要买额外的网关盒子，不依赖云端也能本地告警。

> 状态：协议设计中，**先打磨框架再动工**（磨刀不误砍柴工）。参考实现尚未开始；当前工作是把规范磨到两个互不认识的开发者照着写就能互通的程度。

## 当前版本（以这两个为准）

| 文档 | 版本 | 状态 |
|---|---|---|
| 主协议 | [v0.3.2](protocol/ajp1-main-v0.3.2.md) | 当前版 |
| 安全与线级协议规范 | [v0.4.1](wire/ajp1-wire-v0.4.1.md) | 当前版（v0.4-draft 已被取代） |

- **主协议 v0.3.2**：架构、设备分级、消息模型、HA 对接、可靠投递、事件生命周期。
- **线级规范 v0.4.1**：空中帧格式、密钥派生、配对握手、CBOR Registry、测试向量。凡涉及空中帧格式、密钥派生、配对握手、CBOR 编号之处，**以线级规范为准**；与主协议冲突时，以线级规范为准。

历史版本保留在 `protocol/` 与 `wire/` 目录中，仅供追溯。

## 架构一句话

两层：**ESP-NOW（设备 ↔ 音箱）+ MQTT（音箱 ↔ 云端/手机）**；音箱本身就是网关（broker 放云端，本地控制不走 broker，断网不断联）。HA 核心塞不进音箱，走「HA 来用我们的设备」（MQTT Discovery）。协议不只为 ESP32 设计——数据模型、通信协议、传输、网关接口四层分离。

冻结项：AES-128-GCM（唯一 AEAD）、HKDF-SHA256、Ed25519、确定性 CBOR（RFC 8949）、SPAKE2+（RFC 9383）。线级规范第 15 节有 5 组 Python 实测的十六进制测试向量（握手、中继、失败场景），实现者必须先复现向量再谈互通。

## 评审历史

本协议由 ChatGPT 与 Gemini 两轮以上交叉评审打磨，每一版的评审原文都在 [`reviews/`](reviews/)：

| 版本 | ChatGPT | Gemini |
|---|---|---|
| 主协议 v0.2 | [chatgpt-v0.2-review.md](reviews/chatgpt-v0.2-review.md) | [gemini-v0.2-review.md](reviews/gemini-v0.2-review.md) |
| 主协议 v0.3 | [chatgpt-v0.3-review.md](reviews/chatgpt-v0.3-review.md) | [gemini-v0.3-review.md](reviews/gemini-v0.3-review.md) |
| 主协议 v0.3.1 | [chatgpt-v0.3.1-review.md](reviews/chatgpt-v0.3.1-review.md) | [gemini-v0.3.1-review.md](reviews/gemini-v0.3.1-review.md) |
| 主协议 v0.3.2 | [chatgpt-v0.3.2-review.md](reviews/chatgpt-v0.3.2-review.md) | [gemini-v0.3.2-review.md](reviews/gemini-v0.3.2-review.md) |
| 线级规范 v0.4-draft | [chatgpt-v0.4-draft-review.md](reviews/chatgpt-v0.4-draft-review.md) | [gemini-v0.4-draft-review.md](reviews/gemini-v0.4-draft-review.md) |

最新一轮（v0.4-draft 评审）共识：架构通过，线级暂不冻结；8 + 6 个 P0 全部修进 v0.4.1（L1 双向私钥持有证明、配对密钥派生独立成章、信标带音箱凭证、HKDF Info 38 字节、ACK 加 ack_boot 与 error_code、CBOR Registry 补齐、中继重放统一）。

## 待决问题

- **v0.4.1 冻结与否**：Gemini 认为修完即可冻结为 v0.4；ChatGPT 认为还需再评一轮。欢迎第三方的独立意见。
- **参考实现**：冻结后进入 ESP32-C3（设备端）+ ESP32-S3（音箱网关）最小闭环原型验证；测试向量必须覆盖失败场景（错误签名、错误 Nonce、旧 boot、重复 seq、错误证书、错误 PAKE 口令）。

## 如何评审

1. 先读 [线级规范 v0.4.1](wire/ajp1-wire-v0.4.1.md)，再读 [主协议 v0.3.2](protocol/ajp1-main-v0.3.2.md)。
2. 评审标准：**两个独立开发者能否仅凭规范实现并互通**——配对握手、密钥派生、帧格式、CBOR Registry 四个基础部分是否达到真正可互操作的程度。
3. 指出的问题请按 P0（导致认证失效、密钥无法正确派生、实现不兼容、异常无法恢复）/ P1（实现二义性）分级，并给出可执行的修改方案；不要建议推倒重写或直接开始写代码。

## 许可

本文档采用 [CC BY 4.0](LICENSE) 许可。

---

*发起：张晓辉（平顶山）。背景：以老人音箱为核心，扩展雷达监测、智能家居、智能药箱等全套适老化设备，吸引开发者共同制定标准。*
