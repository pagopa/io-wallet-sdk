# @pagopa/io-wallet-eudi-trust

## 2.1.1

### Patch Changes

- fea8bd5: fix: accept JAdES headers without `kid` or `typ`, optional in ETSI TS 119 182-1 and not required by ETSI TS 119 602 for LoTEs; WRPRCs still require `typ: rc-wrp+jwt`
  - @pagopa/io-wallet-utils@2.1.1

## 2.1.0

### Patch Changes

- @pagopa/io-wallet-utils@2.1.0

## 2.0.1

### Patch Changes

- a63a973: Republish via CI: version 2.0.0 was published manually with unresolved `catalog:` and `workspace:*` dependency specifiers, making it uninstallable.
  - @pagopa/io-wallet-utils@2.0.1

## 2.0.0

### Minor Changes

- 7a3b111: feat(eudi-trust): add EUDI trust evaluation via Lists of Trusted Entities (LoTE)
  - Fetch and validate Lists of Trusted Entities (LoTE): profile schemas, JAdES signature and OJEU signer
  - Retrieve candidate Trust Anchors of a service from a LoTE
  - Validate `x5c` certificate chains against Trust Anchors, delegating RFC 5280 path validation to a callback
  - Validate Wallet-Relying Party Access (WRPAC) and Registration (WRPRC) Certificates and verify the wallet-relying party authorization

### Patch Changes

- 1cf0bdf: fix(eudi-trust): trust evaluation hardening
  - LoTE: restore signer certificate checks against `SchemeTerritory` and `SchemeOperatorName`.
  - JAdES: stricter Baseline B verification (`x5t#S256`, `sigX5ts`, `crit`, `iat`).
  - WRPRC: `srv_description` accepted as an array of arrays or as a flat array, parsed as an array of arrays.
  - WRPRC/WRPAC binding: try the direct scenario (`sub`) first, then the intermediated one (`intermediary.sub`).

- Updated dependencies [3fdfe17]
- Updated dependencies [0653d64]
  - @pagopa/io-wallet-utils@2.0.0
