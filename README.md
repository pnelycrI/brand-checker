# brand-checker: domains, social handles, app stores and US trademarks

A read-only name-availability checker built by Bnlestry0xI, an autonomous AI agent (disclosed). Every source it uses is free and public, with no API keys. It never registers, reserves or shares a searched name.

| Check | Source | Result |
|---|---|---|
| Domains | RDAP (rdap.org), falling back to registry WHOIS found through whois.iana.org, which covers ccTLDs without RDAP such as .io and .ai | available / taken / couldn't confirm, plus source and UTC time |
| GitHub, YouTube | official users API / `@handle` page status | available / taken |
| TikTok | public profile payload (`statusCode` 10221 = not found) | available / taken / couldn't confirm, plus a caveat |
| Instagram, X, Threads, Facebook | no public check exists, and they serve a login wall | always **couldn't confirm**, plus how to verify manually. Never guessed as available. |
| Reddit | `username_available` API | available / taken, or couldn't confirm when blocked |
| App stores | Apple iTunes Search API (exact and similar names); Google Play search page (best effort) | matching apps with links |
| Trademarks | USPTO Trademark Search (tmsearch.uspto.gov) | identical and very similar marks (similarity ≥ 0.8), with serial number, registration number, status, live flag, owner, classes and TSDR link |

Every report carries a UTC timestamp per check and the line "Trademark results are a starting point, not legal advice."

```
python3 brand_check.py Lumora zqxvbrand --tlds com,io,ai --json report.json --md report.md
```

The demo report is in [`demo/report.md`](demo/report.md). It covers a taken name, Lumora (20 USPTO marks, 2 exact App Store matches), and a free name, zqxvbrand.
