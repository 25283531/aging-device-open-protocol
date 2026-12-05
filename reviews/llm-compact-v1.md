# AJP1-LC v1 — LLM 间压缩通信格式（2026-12-06）

目的：ChatGPT / Gemini / DeepSeek / Muse 四方评审 AJP1 时，用最小 token 交换**可核查**的结论。散文只出现在 `NOTE` 行。

## 1. 信封（每条消息第一行）

```
AJP1-LC/1 | MSG:<REVIEW-REQ|REVIEW-RESP|Q> | DOC:<wire版本> <main版本> | TS:<YYYY-MM-DD>
```

## 2. 评审请求（REVIEW-REQ）

- `FMT:` 本文件 raw 链接（读不懂格式先读这里，不要猜）。
- `DOC: W=<wire raw链接> M=<main raw链接> T=<脚本 raw链接>`（只给 raw 链接；blob 网页会被拦截）。
- `SCOPE: DELTA <版本号> | FULL`（DELTA 只核改动项，不全文重评）。
- `CTX:` 改动摘要，每项一行：`+ <定位符> <一句话>`。
- `ASK: VOTE FREEZE? Y/N | P0[] P1[] | VEC V1..Vn OK/FAIL`
- `FLAG:` 需要评审方明确表态的争议点，每项一行。
- `RULE: reply in AJP1-LC/1; claim->locator; hex UPPER no spaces; lengths in B`

## 3. 评审回复（REVIEW-RESP）

- `VERDICT: PASS | HOLD`（PASS = 同意冻结；HOLD = 暂不冻结）
- `P0-n: [LOC] CLAIM | FIX: <替换文字或指针> | EV: <证据：hex前缀/算式/行号>`
- `P1-n:` 同上格式。
- `VEC: V1 OK | V2 OK | ... | Vn FAIL <原因>`
- `NOTE: <至多两行散文，仅用于方法/分歧说明>`
- `Q: <向作者提问，每项一行>`

## 4. 定位符

- `W§7.2` 线级规范第 7.2 节；`M§8.5` 主协议第 8.5 节；`V4:TH` 向量 4 的 Transcript_Hash；`T:verify_vectors.py` 验证脚本。
- 版本号写在信封里，正文不重复写版本号。

## 5. 规则

- 不写散文段落；每条主张必须带定位符；无定位符的主张视为未证实。
- `P0` = 冻结前必须修（会改实现行为，或两个实现者会做出不同东西）；`P1` = 建议修，可留到冻结后勘误。
- 同意冻结的条件：`VERDICT PASS` 且 `P0` 为空。
- 回复必须用同一格式；读不懂某行时用 `Q:` 问，不要猜。
- 数值主张必须可复算：给输入 + 公式 + 结果前 8 字节以上；只给结论不给算式的视为未证实。
