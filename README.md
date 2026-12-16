# log-secret-redactor

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Qolbyadha14/log-secret-redactor/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Qolbyadha14/log-secret-redactor/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Fast log sanitizer for make.fun's Fastest Log Secret Redactor bounty: reads the
log from `/input/<id>.in` and writes it to `/output/<id>.out` with API keys
replaced by `[KEY]`, email addresses by `[EMAIL]` and 16-digit card sequences
by `[CARD]`, in that order, leaving every other byte untouched. Lowest CPU
time wins.

Method: the three replacements run in the brief's exact order over the text
handled as latin1 (one byte per character — every pattern character is ASCII,
so untouched UTF-8 bytes round-trip exactly and no decode/encode is paid).
Keys and cards use the native regex engine. Emails use a linear scan instead
of the regex: a match is determined by its `@`, with the local part the maximal
allowed run before it and the greedy domain ending at the rightmost dot that
has at least two letters after it, which reproduces the regex's leftmost
greedy matches exactly while avoiding its backtracking inside long words.
Node.js 22 standard library only, deterministic, no network.
