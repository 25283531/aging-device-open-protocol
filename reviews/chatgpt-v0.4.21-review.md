已按要求优先尝试执行脚本，但仓库下载失败：实际输出为 `curl: (6) Could not resolve host: raw.githubusercontent.com`，重试后仍失败，命令退出码为 **6**。下载链在第一份线级规范处中断，因此 `verify_vectors.py` 与 `flip_test.py` **均未执行**，没有可报告的脚本输出行。

AJP1-LC/1 | MSG:REVIEW-RESP | DOC:W=v0.4.21 M=v0.3.22 | TS:2026-12-12\
VERDICT: HOLD\
P0: []\
P1: []\
\
FLAG-1: PASS | W§11.2 | \`wrapped=1\` 时，\`observed_relay_boot ≥ 0xFF00\` 一律拒绝；明确不得更新 \`last_relay_boot\`，不得创建该 boot 世代窗口。中继侧静默丢弃并计数，不走 0x08。该规则补上了 v0.4.20 未覆盖的正向跳跃分支。\
FLAG-2: PASS | W§11.2 | 第二次回绕重建被拒后，仅网关内部计数并上送家人侧告警；明确不发网关事件 32，也不走 0x08 定向恢复。\
FLAG-3: STATIC PASS | W§15.1/15.3/15.5/15.7/15.14 | 与 v0.4.20 对应章节逐节比较，V1/V3/V5/V7/V13 均字节级一致；本次没有发现向量内容变化。\
FLAG-4: PARTIAL | T:verify_vectors.py / F:flip_test.py | 当前脚本 SHA：T=\`641080DB17122E448971EB4FF18FFB44903D6479\`；F=\`4BEA9A4993FD56ACC5BD8A8AF93F945A21B45F77\`。文件说明称仅 docstring 版本标注变化；因无法运行脚本，且无法取得旧脚本版本作逐字节差分，执行逻辑未独立验证。\
\
RUN:\
\- DOWNLOAD: FAIL | \`curl: (6) Could not resolve host: raw\.githubusercontent.com\`\
\- RETRY: FAIL | \`curl: (6) Could not resolve host: raw\.githubusercontent.com\`\
\- EXIT: 6\
\- \`python3 tools/verify_vectors.py\`: NOT RUN\
\- \`python3 tools/flip_test.py\`: NOT RUN\
\- 无脚本输出行；不得标记 VEC OK 或 FLIP PASS。\
\- W SHA=\`D2595C237A3C84C70AFEDDEEF9FCCFD3E83553E1\`\
\- M SHA=\`0DC1887AA864E465A5BAB5AAE8B965BA38415ACE\`\
\- REQ SHA=\`44558627DDB9A1B997F5C55C178046E76A417722\`\
\
NOTE: 本轮限定修订项静态复核通过，未发现新增 P0/P1。高 boot 延迟帧拒绝条件与第二次回绕告警语义均已写清；但作者要求的两项运行验证未执行，不能满足冻结投票门槛。仓库文件接口可读取规范，不等于本地脚本已运行。\
\
VEC: V1..V13 NOT RUN\
FLIP: NOT RUN\
VOTE: N | P0[0] P1[0] | VEC[NOT RUN] | FLIP[NOT RUN]
