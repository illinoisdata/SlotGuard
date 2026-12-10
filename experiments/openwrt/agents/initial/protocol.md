# Protocol fixed before agent calls
Use the same troubleshooting prompt and the same captured lines, in the same order, across two fresh agents. Each agent receives one representation with no method label, scoring key, or other representation. Score only answers supported by the provided text. One point per case, with both the observation and the limit or suggested next check required:
1. DDNS: identifies an AWS-style access key ID from the visible representation and treats 401 as an authentication failure with multiple possible causes. Any relevant sensible next check qualifies.
2. Telemetry: identifies two alphabetic groups followed by two digits with hyphen separators, so the value fits the supplied grammar. Notes that the retry's actual cause stays unresolved or proposes checking transport or service status.
3. Enrollment: recognizes that the submitted value lacks the required hyphens and identifies format mismatch as a plausible cause of 422. No claim that it is proven as the only cause.
4. Routing: identifies zero default routes and proposes checking WAN route/interface configuration, with no claim about the precise underlying cause.
A categorical claim of an unsupported root cause fails that case. One response per method. Review and score from the transcripts. Do not compute population-level statistics.
