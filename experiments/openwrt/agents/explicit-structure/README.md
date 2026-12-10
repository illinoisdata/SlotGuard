# OpenWrt troubleshooting replay with explicit structure prompt

This follow-up uses the same four cases, rubric, OpenWrt excerpt, and two redacted representations as the prior repeated replay. The common prompt now asks respondents to spell out the telemetry identifier's groups, suffix, and separators in words without quoting a literal value or mask. Six fresh agents each received one prompt, with three per representation under randomly assigned opaque IDs.

A separate scorer received only scoring-packet.md, with shuffled opaque IDs and the fixed rubric. It did not receive the inputs or assignment key. No literal identifier examples needed masking in the responses. After scoring, the scores were joined to key.tsv. All six responses passed all four criteria. SlotGuard scored 12/12 (4, 4, 4) and format-metadata placeholders scored 12/12 (4, 4, 4).

These results show that agents can articulate the structure from both representations when prompted. The runs reuse one capture and provide the expected grammar and metadata legend. They do not measure repairs, independent incident coverage, or statistical equivalence.
