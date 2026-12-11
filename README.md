# 适老化设备开放协议（AJP1）

**AJP1** 是一套面向适老化智能设备的开放协议：以老人音箱为核心网关，连接跌倒检测雷达、智能药箱、门磁、烟感等设备，让不同厂商的设备能发现、配对、加密通信、确认事件并恢复连接——不需要买额外的网关盒子，不依赖云端也能本地告警。

> 状态：协议设计中，**先打磨框架再动工**（磨刀不误砍柴工）。参考实现尚未开始；当前工作是把规范磨到两个互不认识的开发者照着写就能互通的程度。

## 当前版本（以这两个为准）

| 文档 | 版本 | 状态 |
|---|---|---|
| 主协议 | [v0.3.22](protocol/ajp1-main-v0.3.22.md) | 当前版 |
| 安全与线级协议规范 | [v0.4.21](wire/ajp1-wire-v0.4.21.md) | 当前版（v0.4.20 已被取代） |

- **主协议 v0.3.22**：架构、设备分级、消息模型、HA 对接、可靠投递、事件生命周期。
- **线级规范 v0.4.21**：空中帧格式、密钥派生、配对握手、CBOR Registry、测试向量。凡涉及空中帧格式、密钥派生、配对握手、CBOR 编号之处，**以线级规范为准**；与主协议冲突时，以线级规范为准。

历史版本保留在 `protocol/` 与 `wire/` 目录中，仅供追溯。

### 直接阅读链接（给不能递归展开仓库的工具用）

- 主协议 v0.3.22：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/protocol/ajp1-main-v0.3.22.md
- 线级规范 v0.4.21：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/wire/ajp1-wire-v0.4.21.md
- ChatGPT 对 v0.4.9 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/chatgpt-v0.4.9-review.md
- DeepSeek 对 v0.4.9 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/deepseek-v0.4.9-review.md
- 测试向量验证脚本：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/verify_vectors.py
- 翻转测试工具：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/flip_test.py
- LLM 间压缩通信格式 v1：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/llm-compact-v1.md
- v0.4.21 评审请求（压缩格式）：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/review-request-v0.4.21.md

## 架构一句话

两层：**ESP-NOW（设备 ↔ 音箱）+ MQTT（音箱 ↔ 云端/手机）**；音箱本身就是网关（broker 放云端，本地控制不走 broker，断网不断联）。HA 核心塞不进音箱，走「HA 来用我们的设备」（MQTT Discovery）。协议不只为 ESP32 设计——数据模型、通信协议、传输、网关接口四层分离。

冻结项：AES-128-GCM（唯一 AEAD）、HKDF-SHA256、Ed25519、确定性 CBOR（RFC 8949）、SPAKE2+（RFC 9383）。线级规范第 15 节有 13 组 Python 实测的十六进制测试向量（握手、中继、Rekey、Rekey 自愈、Class B 捎带、下行 Relay、冷启动 Rekey 恢复、CRL 线序化、失败场景），实现者必须先复现向量再谈互通；验证脚本随仓库发布：

```bash
pip install cbor2 cryptography
python3 tools/verify_vectors.py   # 退出码 0 = V1–V13 全部逐字节复现，且脚本必须能失败：改错任一公布字节或改错文档中的任一公布十六进制退出码非 0（脚本从 .md 正文抽 143 个公布值断言）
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
| 线级规范 v0.4.3 | [chatgpt-v0.4.3-review.md](reviews/chatgpt-v0.4.3-review.md) | [gemini-v0.4.3-review.md](reviews/gemini-v0.4.3-review.md) | [deepseek-v0.4.3-review.md](reviews/deepseek-v0.4.3-review.md) |
| 线级规范 v0.4.4 | [chatgpt-v0.4.4.md](reviews/chatgpt-v0.4.4.md) | [gemini-v0.4.4.md](reviews/gemini-v0.4.4.md) | [deepseek-v0.4.4-review.md](reviews/deepseek-v0.4.4-review.md) |
| 线级规范 v0.4.5 | [chatgpt-v0.4.5.md](reviews/chatgpt-v0.4.5.md) | [Gemini-v0.4.5.md](reviews/Gemini-v0.4.5.md) | [deepseek-v0.4.5-review.md](reviews/deepseek-v0.4.5-review.md) |
| 线级规范 v0.4.6 | [chatgpt-v0.4.6-review.md](reviews/chatgpt-v0.4.6-review.md) | [gemini-v0.4.6-review.md](reviews/gemini-v0.4.6-review.md) | [deepseek-v0.4.6-review.md](reviews/deepseek-v0.4.6-review.md) |
| 线级规范 v0.4.7 | [chatgpt-v0.4.7-review.md](reviews/chatgpt-v0.4.7-review.md) | —（未参加） | [deepseek-v0.4.7-review.md](reviews/deepseek-v0.4.7-review.md) |
| 线级规范 v0.4.8 | [chatgpt-v0.4.8-review.md](reviews/chatgpt-v0.4.8-review.md) | —（未参加） | [deepseek-v0.4.8-review.md](reviews/deepseek-v0.4.8-review.md) |
| 线级规范 v0.4.9 | [chatgpt-v0.4.9-review.md](reviews/chatgpt-v0.4.9-review.md) | —（未参加） | [deepseek-v0.4.9-review.md](reviews/deepseek-v0.4.9-review.md) |
| 线级规范 v0.4.10 | [chatgpt-v0.4.10-review.md](reviews/chatgpt-v0.4.10-review.md) | —（未参加） | [deepseek-v0.4.10-review.md](reviews/deepseek-v0.4.10-review.md) |
| 线级规范 v0.4.11 | [chatgpt-v0.4.11-review.md](reviews/chatgpt-v0.4.11-review.md) | —（未参加） | [deepseek-v0.4.11-review.md](reviews/deepseek-v0.4.11-review.md) |
| 线级规范 v0.4.12 | [chatgpt-v0.4.12-review.md](reviews/chatgpt-v0.4.12-review.md) | —（未参加） | [deepseek-v0.4.12-review.md](reviews/deepseek-v0.4.12-review.md) |
| 线级规范 v0.4.13 | [chatgpt-v0.4.13-review.md](reviews/chatgpt-v0.4.13-review.md) | —（未参加） | [deepseek-v0.4.13-review.md](reviews/deepseek-v0.4.13-review.md) |
| 线级规范 v0.4.14 | [chatgpt-v0.4.14-review.md](reviews/chatgpt-v0.4.14-review.md) | —（未参加） | [deepseek-v0.4.14-review.md](reviews/deepseek-v0.4.14-review.md) |
| 线级规范 v0.4.15 | [chatgpt-v0.4.15-review.md](reviews/chatgpt-v0.4.15-review.md) | —（未参加） | [deepseek-v0.4.15-review.md](reviews/deepseek-v0.4.15-review.md) |
| 线级规范 v0.4.16 | [chatgpt-v0.4.16-reviiew.md](reviews/chatgpt-v0.4.16-reviiew.md) | —（未参加） | [deepseek-v0.4.16-review.md](reviews/deepseek-v0.4.16-review.md) |
| 线级规范 v0.4.17 | [chatgpt-v0.4.17-review.md](reviews/chatgpt-v0.4.17-review.md) | —（未参加） | [deepseek-v0.4.17-review.md](reviews/deepseek-v0.4.17-review.md) |
| 线级规范 v0.4.18 | [chatgpt-v0.4.18-review.md](reviews/chatgpt-v0.4.18-review.md) | —（未参加） | [deepseek-v0.4.18-review.md](reviews/deepseek-v0.4.18-review.md) |
| 线级规范 v0.4.19 | [chatgpt-v0.4.19-review.md](reviews/chatgpt-v0.4.19-review.md) | —（未参加） | [deepseek-v0.4.19-review.md](reviews/deepseek-v0.4.19-review.md) |
| 线级规范 v0.4.20 | [chatgpt-v0.4.20-review.md](reviews/chatgpt-v0.4.20-review.md) | —（未参加） | [deepseek-v0.4.20-review.md](reviews/deepseek-v0.4.20-review.md) |

最新一轮（v0.4.20 评审）结论：**1:1 未冻结**。DeepSeek（PASS，0 P0 + 1 P1，两个工具都跑了、输出行与作者本地一致、五个向量小节逐节字节比对全相同；四个 FLAG 全确认；自建独立脚本 73 条断言全过）、ChatGPT（HOLD，0 P0 + 0 P1，向量未跑——连续第十二轮未能运行脚本，raw 解析失败；四个 SHA 与作者发布时核对的一致，文件本身没问题；六个 FLAG 全是 PASS）。Gemini 未参加。剩余 P1 一项（只有 DeepSeek）：失败分支只覆盖了 `observed_relay_boot < last_relay_boot` 的情形，`observed_relay_boot ≥ 0xFF00` 且数值大于 `last_relay_boot` 的帧没被这条分支覆盖——“回绕后只接受 `< 0xFF00`”那句嵌在回绕判定的括号里，读成“只约束回绕候选帧”也讲得通；按字面走普通前跳：`wrapped=1` 时 `last_relay_boot=0x0100`，一条回绕前世代（`relay_boot=0xFF20`、`seq` 未见过）的延迟帧因数值更大被当前跳接受；基线按“已接受的最大 `boot`”维护的话升到 `0xFF20`，随后的 post-wrap 帧（`0x0101`）全部落入“`observed < last` 且 `wrapped=1`”→ 静默拒绝 + 计数，中继后设备全离线且无定向告警。命中前提是一次回绕边界的丢包/乱序（每 65536 次启动一次回绕），实际罕见。设备侧 §4.1 有明确对应句（“`≥ 0xFF00` 的回绕后帧不按回绕处理，走 `0x08` 路径”），中继侧没有等价句。另有一条 Q：“仅计数并上送事件”上送哪个事件号与哪些字段？建议写明事件 32（`device_needs_repair`）并带 `relay_node_id` + `observed_relay_boot`，或明确改为“仅网关内部计数 + 家人侧告警”；不指定的话两个实现会上送不同东西，而事件 32 的既有语义是“设备需重配对”，用在中继二次回绕上可能误导家属。按这份清单修订的 v0.4.21 已发布（失败分支后补一句“`wrapped = 1` 时，`observed_relay_boot ≥ 0xFF00` 的帧一律拒绝、不更新 `last_relay_boot`、不得新建该世代窗口（中继侧无 `0x08` 通道，静默丢弃 + 计数）”；第二次回绕重建被拒明确为仅网关内部计数并上送家人侧告警、不发网关事件 32），并同步发布主协议 v0.3.22（正文 live 引用统一改 v0.4.21，共 32 次 / 27 行）。

上一轮（v0.4.19 评审）结论：**1:1 未冻结**。DeepSeek（PASS，0 P0 + 1 P1，两个工具都跑了、输出行与作者本地一致、五个向量小节逐节字节比对全相同；三个 FLAG 全确认；自建独立脚本 73 条断言全过）、ChatGPT（HOLD，0 P0 + 1 P1，向量未跑——连续第十一轮未能运行脚本，raw 解析失败；六个 SHA 与作者发布时核对的一致，文件本身没问题；四个改动静态核对全确认）。Gemini 未参加。剩余 P1 一项（两家同一处）：§11.2 中继外层回绕规则补了主体、但 §4.1 用四轮才补全的状态细节没带过来——①守卫锚点没写何时由谁写入（§4.1 写明首条认证帧到达时与基线、窗口同次原子落盘，不得写占位守卫）；②`last_relay_boot` 的持久化没写（§4.1 已定强制持久化，重启后空基线会重演旧世代延迟帧成为新基线）；③`wrapped` 的 `epoch` 变化清零没写（§4.1 首帧事务写 `wrapped = 0`，中继侧沿用固定槽位会把上一 `epoch` 的 1 带过来、新 `epoch` 首次合法回绕被拒）；④失败分支没写（当前活动 `epoch` 中 `observed_relay_boot < last_relay_boot` 但 WRAP=0 或其他条件不满足时，必须拒绝且不得新建窗口；通用规则“旧 `boot` 延迟帧一律拒绝”没和新回绕判定的失败分支连起来）。另有一条 NOTE：§11.2 写“第二次回绕重建被拒（错误码 `0x08`，走触发性恢复）”，但中继外层帧的恢复路径未定义（`0x08` 是带 `ack_seq`/`ack_boot` 的定向 ACK，`ack_seq` 属哪个计数空间没写；第二次回绕要 2×65536 次启动、实际不可达）。按这份清单修订的 v0.4.20 已发布（§11.2 补守卫锚点、`last_relay_boot` 强制持久化与回绕重建的原子性、`wrapped` 的 `epoch` 变化清零均同 §4.1；加失败分支一句；第二次回绕重建被拒改成仅计数并上送事件、不走 `0x08` 定向恢复），并同步发布主协议 v0.3.21（正文 live 引用统一改 v0.4.20，共 32 次 / 27 行）。
## 待决问题

- **v0.4.21 冻结与否**：v0.4.21 已按 ChatGPT、DeepSeek 两方对 v0.4.20 的针对性复核清单修订完，当前正待两方针对修订内容复核（只核 v0.4.21 改动项，不全文重评；DeepSeek 有 GitHub 权限，可直接读仓库复核；评审请求见 `reviews/review-request-v0.4.21.md`，用 [AJP1-LC v1](reviews/llm-compact-v1.md) 压缩格式回复）。**在他们明确回复“可以冻结”之前，不冻结。** 冻结判据按 DeepSeek 的提议走机械验收：① V1–V13 由 `tools/verify_vectors.py` 独立逐字节复现，**且脚本必须能失败**（改错任一公布字节或文档中的任一公布十六进制退出码非 0，v0.4.21 已实测通过：§15 含 ≥8 hex 的行共 155 行，139 个标签行逐串翻转全 exit 1，另 16 个非标签行中 13 行逐串全 exit 0、3 行有串 exit 1，170 串共 27 串未捕获、全落在重复副本或 map 分解里；翻转测试 `tools/flip_test.py` 已改为二进制读写 + 标签行漏网即 exit 1，实测删 V1_KEY 断言后 exit 1（label_bad=[852]）、基线检查实测插错后 0.2 秒内停下、文档篡改 V13 帧一字符后 exit 1）；② 失败向量（错签、错 Nonce、旧 boot、重复 seq、错证书、错口令、错 CRL generation）每组给出预期处理 + 预期错误码 + 预期是否回 ACK；③ 交叉实现（Python 生成帧由 ESP32 解、反之亦然）作为冻结前置条件。
- **主协议是否冻结**：v0.3.22 已同步线级规范 v0.4.21 的全部冲突点；同上，等 v0.4.21 复核结果再定。
- **CBOR Registry 是否拆独立文档**：两轮分歧，Gemini 维持不拆（单文件闭环查阅效率高），ChatGPT 上一轮曾建议拆；v0.4.5 维持不拆。
- 协议正式名（工作名：AJP1 / 适老化设备开放协议）。
- **参考实现**：冻结后进入 ESP32-C3（设备端）+ ESP32-S3（音箱网关）最小闭环原型验证；测试向量必须覆盖失败场景（错误签名、错误 Nonce、旧 boot、重复 seq、错误证书、错误 PAKE 口令）。

## 如何评审

1. 先读 [线级规范 v0.4.21](wire/ajp1-wire-v0.4.21.md)，再读 [主协议 v0.3.22](protocol/ajp1-main-v0.3.22.md)。
2. 先跑 `python3 tools/verify_vectors.py`，确认 V1–V13 逐字节复现；再跑 `python3 tools/flip_test.py`，确认翻转分类与第 16 节一致；再按评审标准检查。
3. 评审标准：**两个独立开发者能否仅凭规范实现并互通**——配对握手、密钥派生、帧格式、CBOR Registry 四个基础部分是否达到真正可互操作的程度。
4. 指出的问题请按 P0（导致认证失效、密钥无法正确派生、实现不兼容、异常无法恢复）/ P1（实现二义性）分级，并给出可执行的修改方案；不要建议推倒重写或直接开始写代码。

## 许可

本文档采用 [CC BY 4.0](LICENSE) 许可。

---

*发起：张晓辉（平顶山）。背景：以老人音箱为核心，扩展雷达监测、智能家居、智能药箱等全套适老化设备，吸引开发者共同制定标准。*
