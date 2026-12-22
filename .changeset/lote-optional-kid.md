---
"@pagopa/io-wallet-eudi-trust": patch
---

fix: accept JAdES headers without `kid` or `typ`, optional in ETSI TS 119 182-1 and not required by ETSI TS 119 602 for LoTEs; WRPRCs still require `typ: rc-wrp+jwt`
