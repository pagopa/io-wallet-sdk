---
"@pagopa/io-wallet-eudi-trust": minor
---

feat(eudi-trust): port EUDI trust evaluation to the SDK

- Fetch and validate Lists of Trusted Entities (LoTE): profile schemas, JAdES signature and OJEU signer
- Retrieve candidate Trust Anchors of a service from a LoTE
- Validate `x5c` certificate chains against Trust Anchors, delegating RFC 5280 path validation to a callback
- Validate Wallet-Relying Party Access (WRPAC) and Registration (WRPRC) Certificates and verify the wallet-relying party authorization