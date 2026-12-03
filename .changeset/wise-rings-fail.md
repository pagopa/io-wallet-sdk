---
"@pagopa/io-wallet-eudi-trust": patch
---

fix(eudi-trust): trust evaluation hardening

- LoTE: restore signer certificate checks against `SchemeTerritory` and `SchemeOperatorName`.
- JAdES: stricter Baseline B verification (`x5t#S256`, `sigX5ts`, `crit`, `iat`).
- WRPRC: `srv_description` as an array of arrays.
- WRPRC/WRPAC binding: use `intermediary.sub` when present.