# @pagopa/io-wallet-eudi-trust

## 2.0.0

### Minor Changes

- 7a3b111: feat(eudi-trust): add EUDI trust evaluation via Lists of Trusted Entities (LoTE)
  - Fetch and validate Lists of Trusted Entities (LoTE): profile schemas, JAdES signature and OJEU signer
  - Retrieve candidate Trust Anchors of a service from a LoTE
  - Validate `x5c` certificate chains against Trust Anchors, delegating RFC 5280 path validation to a callback
  - Validate Wallet-Relying Party Access (WRPAC) and Registration (WRPRC) Certificates and verify the wallet-relying party authorization

### Patch Changes

- Updated dependencies [3fdfe17]
- Updated dependencies [0653d64]
  - @pagopa/io-wallet-utils@2.0.0
