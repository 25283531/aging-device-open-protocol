本轮已先尝试按要求下载仓库并运行两项脚本，但环境在获取线级规范时即发生 DNS 解析失败（`curl: (6) Could not resolve host: raw.githubusercontent.com`）。下载链中断，`verify_vectors.py`**&#x20;和&#x20;**`flip_test.py`**&#x20;均未执行**；因此不能将向量或翻转测试标记为通过。

我会继续尝试通过 GitHub 文件接口读取 v0.4.20 规范及评审请求，只对 §11.2 本次修订涉及的状态机细节作静态复核。AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.20 M=v0.3.21 | TS:2026-12-11\
VERDICT: HOLD\
P0: []\
P1: []\
\
FLAG-1: PASS | W§11.2:L733 | 首条外层 AEAD 认证帧到达时才建立守卫锚点，并与基线、重放窗口原子落盘；此前 key_epoch 写入不得写占位守卫；缺失视为未建立。\
FLAG-2: PASS | W§11.2:L733 | last_relay_boot 明确为强制持久化状态，与对应世代重放窗口及 wrapped 同次原子提交；epoch 首帧事务同时写入 key_epoch 记录、守卫锚点、last_relay_boot、窗口及 wrapped=0；epoch 变化清零；持久化失败进入安全故障态。\
FLAG-3: PASS | W§11.2:L733 | 当前活动 epoch 中 observed_relay_boot < last_relay_boot 时，只有完整满足回绕条件且 wrapped=0 才能重建；否则拒绝帧，不得重置或新建该 boot 世代窗口。失败分支明确，无实现选择歧义。\
FLAG-4: PASS | W§11.2:L733 | 第二次回绕重建改为拒绝、计数并上送事件，不再走未定义的 0x08 定向恢复；与发送侧 wraps≥2 禁发规则一致。\
FLAG-5: PASS | M§154-211 | 主协议正文 live 引用已同步至 v0.4.20；历史修订记录保留旧版本号，处理合理。\
FLAG-6: STATIC PASS | W§15.1/15.3/15.5/15.7/15.14 | 与 v0.4.19 对应文本逐节比较，V1/V3/V5/V7/V13 五节完全一致；这是静态文本比较，不代表脚本验证通过。\
\
RUN:\
\- DOWNLOAD: FAIL | \`curl: (6) Could not resolve host: raw\.githubusercontent.com\`\
\- \`python3 tools/verify_vectors.py\`: NOT RUN | 规范文件下载失败，未执行，无脚本输出行。\
\- \`python3 tools/flip_test.py\`: NOT RUN | 下载链中断，未执行，无脚本输出行。\
\- GitHub 文件接口读取成功；W SHA=\`BAFE46F01C384F6DBA33F5A5FD1A13CF8A1D67CC\`；M SHA=\`0E33A12854DC14601ADF78FB4239929F2B965E78\`；T SHA=\`215BC16180D83A28679B16BDBA40EA5ACF79C7AD\`；F SHA=\`303938D44C72705A0AF7946DB0EC42E44BD5021B6\`。\
\
NOTE: §11.2 本轮四项状态机修订均通过静态复核，未发现新增 P0/P1。由于两项强制脚本均未实际执行，不能报告 VEC OK，也不能满足冻结验证门槛。\
\
VEC: V1..V13 NOT RUN\
FLIP: NOT RUN\
VOTE: N | P0[0] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]
