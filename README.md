# 适老化设备开放协议（AJP1）

**AJP1** 是一套面向适老化智能设备的开放协议：以老人音箱为核心网关，连接跌倒检测雷达、智能药箱、门磁、烟感等设备，让不同厂商的设备能发现、配对、加密通信、确认事件并恢复连接——不需要买额外的网关盒子，不依赖云端也能本地告警。

> 状态：协议设计中，**先打磨框架再动工**（磨刀不误砍柴工）。参考实现尚未开始；当前工作是把规范磨到两个互不认识的开发者照着写就能互通的程度。

## 当前版本（以这两个为准）

| 文档 | 版本 | 状态 |
|---|---|---|
| 主协议 | [v0.3.11](protocol/ajp1-main-v0.3.11.md) | 当前版 |
| 安全与线级协议规范 | [v0.4.10](wire/ajp1-wire-v0.4.10.md) | 当前版（v0.4.9 已被取代） |

- **主协议 v0.3.11**：架构、设备分级、消息模型、HA 对接、可靠投递、事件生命周期。
- **线级规范 v0.4.10**：空中帧格式、密钥派生、配对握手、CBOR Registry、测试向量。凡涉及空中帧格式、密钥派生、配对握手、CBOR 编号之处，**以线级规范为准**；与主协议冲突时，以线级规范为准。

历史版本保留在 `protocol/` 与 `wire/` 目录中，仅供追溯。

### 直接阅读链接（给不能递归展开仓库的工具用）

- 主协议 v0.3.11：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/protocol/ajp1-main-v0.3.11.md
- 线级规范 v0.4.10：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/wire/ajp1-wire-v0.4.10.md
- ChatGPT 对 v0.4.9 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/chatgpt-v0.4.9-review.md
- DeepSeek 对 v0.4.9 的评审：https://github.com/25283531/aging-device-open-protocol/blob/master/reviews/deepseek-v0.4.9-review.md
- 测试向量验证脚本：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/tools/verify_vectors.py
- LLM 间压缩通信格式 v1：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/llm-compact-v1.md
- v0.4.10 评审请求（压缩格式）：https://raw.githubusercontent.com/25283531/aging-device-open-protocol/master/reviews/review-request-v0.4.10.md

## 架构一句话

两层：**ESP-NOW（设备 ↔ 音箱）+ MQTT（音箱 ↔ 云端/手机）**；音箱本身就是网关（broker 放云端，本地控制不走 broker，断网不断联）。HA 核心塞不进音箱，走「HA 来用我们的设备」（MQTT Discovery）。协议不只为 ESP32 设计——数据模型、通信协议、传输、网关接口四层分离。

冻结项：AES-128-GCM（唯一 AEAD）、HKDF-SHA256、Ed25519、确定性 CBOR（RFC 8949）、SPAKE2+（RFC 9383）。线级规范第 15 节有 12 组 Python 实测的十六进制测试向量（握手、中继、Rekey、Rekey 自愈、Class B 捎带、下行 Relay、冷启动 Rekey 恢复、CRL 线序化、失败场景），实现者必须先复现向量再谈互通；验证脚本随仓库发布：

```bash
pip install cbor2 cryptography
python3 tools/verify_vectors.py   # 退出码 0 = V1–V12 全部逐字节复现，且脚本必须能失败：改错任一公布字节或改错文档中的任一公布十六进制退出码非 0（脚本从 .md 正文抽 114 个公布值断言）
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

最新一轮（v0.4.9 评审）结论：**1:1 未冻结**。DeepSeek（PASS，0 P0 + 2 P1，自建实现重算 V1–V3/V5–V12 共 73 条断言全过、V4/V6 跑仓库脚本 exit 0、6 处翻转公布字节实测 exit 1；回绕前置条件与守卫持久化均确认）、ChatGPT（N，0 P0 + 1 P1，向量未跑——拉仓库 DNS 失败，未能独立复验脚本与翻转测试；三个 DELTA 全确认、回绕分支不会让重放帧通过）。Gemini 未参加。两家都确认回绕前置条件与守卫持久化方向正确。剩余 P1：守卫落盘锚点写错（`key_epoch` 一次 Rekey 写两次，设备侧守卫不可能与 `key_epoch` 同次落盘；占位守卫加掉电可能让回绕首帧判 `0x08` 假死锁）、脚本“全量翻转 0 漏网”对 4 行不成立（公共输入 hub_node/dev_node、V12 crl_version/issuer_key_id，翻转均 exit 0）、非持久化 `last_boot` 实现重启后可能接受旧 boot 延迟帧作新基线。按这份清单修订的 v0.4.10 已发布（§4.1 守卫锚点改到首条认证帧到达时、禁占位守卫、守卫缺失即未建立；`last_boot` 改为强制持久化；脚本抽值 133→137、§15 全部 133 个标签行逐行翻转全 exit 1），并同步发布主协议 v0.3.11（正文 live 引用统一改 v0.4.10）。

上一轮（v0.4.8 评审）结论：**0:2 不冻结**。ChatGPT（HOLD，1 P0 + 0 P1，向量未跑——无可执行环境，仅静态检查，SHA 核对与已发布版一致；回绕论证仅对新建于 0xFFxx 的活动 epoch 成立）、DeepSeek（先 PASS 后改 HOLD，1 P0 + 5 P1，自建实现重算 V1–V3/V5–V12 共 73 条断言全过、V4/V6 跑仓库脚本 exit 0、6 处翻转公布字节实测 exit 1；回绕论证部分确认）。Gemini 未参加。两家独立发现同一个 P0：§4.1 回绕判定没限定是哪个 epoch——保留的旧 epoch 可起始于 0x00xx，其早年已认证帧重放可触发基线重建加窗口重置，§8.6 第 2 条保留旧钥与第 6 条试解顺序让这条路走得通；HKDF 的 boot 输入只有帧头低 16 位，AEAD 区分不了旧 epoch 历史帧和回绕后新帧。其余 P1：§15.8“旧 boot”行与 L154 冲突、§8.6 L635“全空间不得再次出现 0”自相矛盾、文末版本行仍是 v0.4.6、脚本“改错任一公布字节即失败”对 16 行不成立（V1/V2 拆分 ct/tag、Nonce、HKDF Info/PRK、V3 两把公钥、V8 重复明文、公共输入）、回绕重建后 last_boot 是否持久化未定义。按这份清单修订的 v0.4.9 已发布（§4.1 回绕判定加前置条件与持久化规则、§15.8“旧 boot”行排除回绕分支、§8.6 L635 改为“同一 boot 世代内”、文末版本行更新、脚本抽值 114→133、全量翻转复测 127 行 0 漏网），并同步发布主协议 v0.3.10（正文 live 引用统一改 v0.4.9）。

更早一轮（v0.4.7 评审）结论：**0:2 不冻结**。ChatGPT（HOLD，1 P0 + 3 P1，向量未跑——无可执行环境，仅静态检查，SHA 核对与已发布版一致；两个 FLAG 均确认）、DeepSeek（HOLD，2 P0 + 6 P1，自建实现重算 V1–V3/V5–V12 共 76 条断言全过、V4/V6 跑仓库脚本 exit 0、6 处翻转公布字节实测 exit 1；两个 FLAG 均确认）。Gemini 未参加（此前已多次同意冻结）。合并后 2 P0 + 7 P1，无一改架构、无一要重算已有向量。头号问题：§4.1/§3.3 的 boot 回绕路径走不通——预防性 Rekey 把新 epoch 基线建成 0xFFxx，回绕后首帧 boot=0x0000 按倒退判进 0x08 死循环，§3.3 的“Rekey 或”只有后一半可达；其余 P0：§4.3 L184 仍写“事件层 message_id 幂等去重挡一次”，与 L183 的 v0.4.7 修正正面冲突（v0.4.7 漏改的一句）。ChatGPT P0-1（§4.1“旧 epoch 帧一律拒绝”与 §8.6 冲突）经核实是误报——该句只在评审请求 CTX 摘要里，不在 §4.1 正文，§4.1 不改。按这份清单修订的 v0.4.8 已发布（§4.1 加音箱侧 16 位回绕判定、§4.3 L184 残留修正、§8.6 与 §15.8 安全故障谓词同步 §4.2、§4.2 L179 重传规则加限定、§8.6 回复帧“0 号”限定为首次切换、§15.8“Rekey 回复丢失”行拆两行、§16 累计表补 v0.4.7/v0.4.8 注记、脚本注释 113→114），并同步发布主协议 v0.3.9（正文 live 引用统一改 v0.4.8、§7.6 REPAIRING 行补回滚说明）。

再早一轮（v0.4.6 评审）结论：**1:2 不冻结**。ChatGPT（HOLD，1 P0 + 3 P1，向量未跑——无可执行环境，仅静态检查，SHA 核对与已发布版一致；V5/V9/V10 三项争议全部确认我方正确）、Gemini（PASS，投冻结票，0 P0 + 4 P1，向量未跑——无 Python 环境，靠手算 XOR 差分验 V8/V9/V10 + V11/V12 CBOR 字节校验；两个 FLAG 均确认）、DeepSeek（HOLD，2 P0 + 10 P1，自建脚本重算 V1–V3/V5–V12 共 66 条断言全过、V4/V6 跑仓库脚本 exit 0、改文档 4 处实测 exit 1；两个 FLAG 均确认）。合并后 3 P0 + 14 P1，无一改架构、无一要重算已有向量（V9 只改 ack_seq=100 重算 ct/Tag）。头号问题：§4.1 last_boot 基线作用域未定——只存单值 boot 实现不了“同一 key_epoch 内 boot 倒退”的判断，重配对后 epoch+1、boot 不变，设备永远卡在 boot<last_boot 死循环；其余 P0：§15.8 失败场景表仍按 v0.4.5（三元组/逐字节相同/向量 8，与 §8.6 第 3 条正面冲突）、§4.3 非事件帧 60 秒重放缺口（同一句里既称事件层去重兜底、又说 ACK/Probe/Relay 外层不进事件去重）。按这份清单修订的 v0.4.7 已发布（last_boot 作用域定为 (node_id, key_epoch)、§15.8 改四元组、§4.3 敏感控制帧立即落盘、§8.6 第 6 条同步冷启动 HMAC 重算、四元组原子更新 + 同 boot 重试复用 seq、§11.2 中继持久化同步 8B 位图、V9 ack_seq 改 100 重算、脚本抽值扩到 114 个公布值），并同步发布主协议 v0.3.8（§7.6 REPAIRING 行引 last_boot 作用域规则、§8.1 事件示例改 fall_confirmed、§13 引用改 v0.4.7）。

更早之前（v0.4.5 评审）结论：**0:3 不冻结**。ChatGPT（4 P0 + 3 P1）、Gemini（5 P0 + 5 P1）、DeepSeek（3 P0 + 10 P1，V1–V10 独立复现全过，93 条断言，自建实现含 SPAKE2+ 群运算与四条签名链；ChatGPT 没跑向量——环境无 cbor2、抓不到 GitHub；Gemini 没跑向量——用 DeepSeek 做的离线增量包评审，无 Python 环境）。两个 FLAG 现三方一致确认（V10 内层 flags `0x56`、V5 外层 flags `0x06`）。合并后 7 P0 + 7 P1，无一改架构、无一要重算已有向量。头号问题：§8.6 的冷启动 Rekey 三元组不可执行——`boot` 进 HKDF Info，重启后密钥变，“重算必得逐字节相同”必然为假；其余 P0：24h 触发与 255 帧余量矛盾、未认证 boot 回滚 DoS、V9 幽灵字节 + §9 重复扣（204/170）、主协议单一字典残留、CRL 线序化未定死、去重缓存两套预算矛盾。**三项裁决已定**：CRL 条目值统一 bstr；L3 永久去重本地库上限 10 万条（仅 L3 事件去重记录，与配对表无关）+ JSONL 归档出口，只有库满且归档失败时才拒配对；同一 boot 内 seq 倒退确认不覆盖（与重放不可区分，自动恢复会重新引入 DoS）。按这份清单修订的 v0.4.6 已发布（Rekey 四元组 + 冷启动重算、24h 触发拆软/硬两档、boot 回滚 DoS 防护、V8/V9/V10 重算、新增向量 11 冷启动恢复与向量 12 CRL 线序化、脚本抽值补 V1/V3），并同步发布主协议 v0.3.7（单一字典收尾）。

最早一轮（v0.4.4 评审）结论：**2:1 暂不冻结**。ChatGPT（3 P0 + 4 P1，文件在 P1-4 处截断，结论与 3 个 P0 完整）、Gemini（同意冻结，无新 P0，2 处 P1 小修——但它只读了线级 §1–12 且是跑仓库脚本而非从正文重算，所以没发现 `mod p` 错误）、DeepSeek（5 P0 + 7 P1，V1–V7 独立复现全过）。合并后 5 P0 + 7 P1，无一改架构、无一要重算已有向量。头号问题：线级 §7.2 写 `w0 = int_be(w0s) mod p`，`p` 在 P-256 语境是域素数不是群阶，正确是 `mod n`（已独立重算核实：`mod n` 与公布 w0 逐字节一致，`mod p` 从第 9 字节开始不同，前 8 字节相同极易看走眼；脚本用的 N256 是对的，只有正文错了）。其余 P0：Rekey 四处互斥、CRL 命中与 Rekey 触发互斥、boot 回滚同段冲突、主协议 9 处与线级冲突。按这份清单修订的 v0.4.5 已发布（`mod n` 修正、Rekey 四处互斥修复、定向通知、CRL 线序化、新增向量 8/9/10、向量 5 外层 flags `0x0E`→`0x06`、脚本改为从 `.md` 正文抽值断言），并同步发布主协议 v0.3.6（单一字典）。**两人分歧已裁决**：SPAKE2+ 点编码按 RFC 9383 附录 C 实测为 65 字节非压缩格式（ChatGPT 的 33 字节是把 M/N 点生成种子误当成握手点编码）；准确表述是 M/N 本身就是 33 字节压缩形式的固定群元素，`pA`/`pB`/`Z`/`V` 是 65 字节非压缩点，两者在附录 C 里并存，不矛盾；`correlation` 按 ChatGPT 的 6 字节方案（`hub_boot || hub_seq`）。

DeepSeek 的第三方评审（8 个 P0 + 12 个 P1）是三份里唯一跑过向量的一份：V1/V2/V3/V5 逐字节复现成功，V4 下游全对，但 Transcript_Hash 枚举 217,728 种合理解释全部不命中（v0.4.1 的 transcript 定义未固定前像）。他 8 个 P0 对 v0.4.2 的核对结果：P0-2（transcript 不可复现）与 P0-3（L2 零向量）已被 v0.4.2 关掉；P0-6（伪造 Pair_Error 锁死配对窗口）与 P0-8（缺批量换钥 Rekey）未关；其余 4 个只关一半。按这份清单修订的 v0.4.3 已发布（证书加 `not_before`、下行命令 Registry 0x40–0x45、Rekey 命令 0x45、Pair_Error 防伪造锁死、测试向量 7 组），并同步发布主协议 v0.3.4。**ACK `peer_epoch` 的裁决已修正（v0.4.4）**：v0.4.3 时裁决“ACK 不需要加 `key_epoch`（重配后 DeviceKey 变了，旧 ACK 必然 AEAD 失败，唯一性由密码学提供）”，该前提对 Rekey 不成立——Rekey 不改变 DeviceKey，只递增 `key_epoch`，失步后旧 ACK 照样能解密，设备无从发现音箱以为它在哪个 epoch。v0.4.4 起 ACK 载荷加 2 字节 `peer_epoch`（音箱记录的、对端设备当前 `key_epoch`），固定部分 10→12 字节，`pending_cmd` 上限直连 203B / 中继 169B（v0.4.4 时的值；v0.4.6 已修正重复扣 1 字节，改为 204B/170B）。

## 待决问题

- **v0.4.10 冻结与否**：v0.4.10 已按 ChatGPT、DeepSeek 两方对 v0.4.9 的针对性复核清单修订完，当前正待两方针对修订内容复核（只核 v0.4.10 改动项，不全文重评；DeepSeek 有 GitHub 权限，可直接读仓库复核；评审请求见 `reviews/review-request-v0.4.10.md`，用 [AJP1-LC v1](reviews/llm-compact-v1.md) 压缩格式回复）。**在他们明确回复“可以冻结”之前，不冻结。** 冻结判据按 DeepSeek 的提议走机械验收：① V1–V12 由 `tools/verify_vectors.py` 独立逐字节复现，**且脚本必须能失败**（改错任一公布字节或文档中的任一公布十六进制退出码非 0，v0.4.10 已实测通过：§15 全部 133 个标签行逐行翻转全 exit 1）；② 失败向量（错签、错 Nonce、旧 boot、重复 seq、错证书、错口令、错 CRL generation）每组给出预期处理 + 预期错误码 + 预期是否回 ACK；③ 交叉实现（Python 生成帧由 ESP32 解、反之亦然）作为冻结前置条件。
- **主协议是否冻结**：v0.3.11 已同步线级规范 v0.4.10 的全部冲突点；同上，等 v0.4.10 复核结果再定。
- **CBOR Registry 是否拆独立文档**：两轮分歧，Gemini 维持不拆（单文件闭环查阅效率高），ChatGPT 上一轮曾建议拆；v0.4.5 维持不拆。
- 协议正式名（工作名：AJP1 / 适老化设备开放协议）。
- **参考实现**：冻结后进入 ESP32-C3（设备端）+ ESP32-S3（音箱网关）最小闭环原型验证；测试向量必须覆盖失败场景（错误签名、错误 Nonce、旧 boot、重复 seq、错误证书、错误 PAKE 口令）。

## 如何评审

1. 先读 [线级规范 v0.4.10](wire/ajp1-wire-v0.4.10.md)，再读 [主协议 v0.3.11](protocol/ajp1-main-v0.3.11.md)。
2. 先跑 `python3 tools/verify_vectors.py`，确认 V1–V12 逐字节复现；再按评审标准检查。
3. 评审标准：**两个独立开发者能否仅凭规范实现并互通**——配对握手、密钥派生、帧格式、CBOR Registry 四个基础部分是否达到真正可互操作的程度。
4. 指出的问题请按 P0（导致认证失效、密钥无法正确派生、实现不兼容、异常无法恢复）/ P1（实现二义性）分级，并给出可执行的修改方案；不要建议推倒重写或直接开始写代码。

## 许可

本文档采用 [CC BY 4.0](LICENSE) 许可。

---

*发起：张晓辉（平顶山）。背景：以老人音箱为核心，扩展雷达监测、智能家居、智能药箱等全套适老化设备，吸引开发者共同制定标准。*
