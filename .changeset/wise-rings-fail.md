---
"@pagopa/io-wallet-eudi-trust": patch
---

fix(eudi-trust): trust evaluation hardening

- LoTE: restore signer certificate checks against `SchemeTerritory` and `SchemeOperatorName`.
- JAdES: stricter Baseline B verification (`x5t#S256`, `sigX5ts`, `crit`, `iat`).
- WRPRC: `srv_description` accepted as an array of arrays or as a flat array, parsed as an array of arrays.
- WRPRC/WRPAC binding: try the direct scenario (`sub`) first, then the intermediated one (`intermediary.sub`).
