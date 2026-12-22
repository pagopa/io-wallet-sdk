# @pagopa/io-wallet-oid-federation

## 2.1.1

### Patch Changes

- @pagopa/io-wallet-utils@2.1.1

## 2.1.0

### Patch Changes

- @pagopa/io-wallet-utils@2.1.0

## 2.0.1

### Patch Changes

- @pagopa/io-wallet-utils@2.0.1

## 2.0.0

### Major Changes

- 0653d64: Removal of the oid4vc-ts external dependency from the monorepo, replacing it with internal implementations across all packages.

### Minor Changes

- 66ed113: feat: align IT-Wallet V1_4 to specs 1.4.7
  - oauth2:
    - PAR (all versions): request object `exp` defaults to `iat` + 300s (previously 1 hour). `createPushedAuthorizationRequest` throws if `expiresAt` is not after `issuedAt` or exceeds it by more than 300s, and `verifyPushedAuthorizationRequest` rejects `exp - iat` > 300s.
    - PAR V1_4: requires `scope` and at least one `openid_credential` in `authorization_details`, makes `idphinting` optional, and uses `typ: oauth-authz-req+jwt` (verification rejects `jwt`, still accepted for V1_0 and V1_3).
    - Wallet Attestation V1_4: `exp - iat` must be less than 24 hours (previously exactly 24 hours was accepted), on creation and verification.
    - PAR and Wallet Attestation V1_4 creation validate `iat`, `exp` and `nbf` on the whole seconds written to the JWT.
  - oid-federation: V1_4 metadata uses `openid_wallet_provider` (legacy `wallet_solution` still accepted), and `federation_entity` requires `homepage_uri` or `organization_uri`.

- 3fdfe17: feat: add IT-Wallet specs V1_5 (signed Credential Issuer metadata, PAR Request Object `typ`/`iss`/`exp`, client attestation PoP `iss` thumbprint, Wallet Attestation v1.5, token response `credential_identifiers`, metadata `parent_credentials`, Key Attestation v1.5 with `key_storage_status` and x5c trust)

### Patch Changes

- Updated dependencies [3fdfe17]
- Updated dependencies [0653d64]
  - @pagopa/io-wallet-utils@2.0.0

## 1.5.8

### Patch Changes

- b12ccc4: Added `issuance_errors_supported` to the v1.3 Issuer's metadata zod validator for backward compatibility.
  - @pagopa/io-wallet-utils@1.5.8

## 1.5.7

### Patch Changes

- 530d96b: Alignement of SDK V1_4 to ITW specs 1.4.6
- Updated dependencies [530d96b]
  - @pagopa/io-wallet-utils@1.5.7

## 1.5.6

### Patch Changes

- fd73233: fix: support object values in one_of operator for metadata_policy
  - @pagopa/io-wallet-utils@1.5.6

## 1.5.5

### Patch Changes

- @pagopa/io-wallet-utils@1.5.5

## 1.5.4

### Patch Changes

- c8c5d65: Support Wallet Solution metadata conforming to v1.4
  - @pagopa/io-wallet-utils@1.5.4

## 1.5.3

### Patch Changes

- 636cf4b: fix: replace bare workspace: with workspace:\* for correct npm publish resolution
  - @pagopa/io-wallet-utils@1.5.3

## 1.5.2

### Patch Changes

- @pagopa/io-wallet-utils@1.5.2

## 1.5.1

### Patch Changes

- 9bdfaea: fix: mdoc credential_signing_alg_values_supported numeric values in SupportedCredentialMetadata V1.0
  - @pagopa/io-wallet-utils@1.5.1

## 1.5.0

### Patch Changes

- @pagopa/io-wallet-utils@1.5.0

## 1.4.2

### Patch Changes

- 5486f3a: Allow numeric values in credential_signing_alg_values_supported for mdoc credentials (Issuer metadata v1.3)
- 2b10c70: Allow it_spid in Credential Issuer v1.3 trust_frameworks_supported for backward compatibility
  - @pagopa/io-wallet-utils@1.4.2

## 1.4.1

### Patch Changes

- 24d0cd7: Implement version-aware dispatchers for improved version handling
- 0209725: Added/completed JSDoc for public callable APIs reachable from package entrypoints across and trimmed packages readme to high-level overview
- Updated dependencies [24d0cd7]
- Updated dependencies [0209725]
  - @pagopa/io-wallet-utils@1.4.1

## 1.4.0

### Patch Changes

- ee0754c: chore(sec): fix security issues identified by dependency auditing by updating development dependencies
- Updated dependencies [ee0754c]
  - @pagopa/io-wallet-utils@1.4.0

## 1.3.0

### Patch Changes

- 0decc23: refactor: remove nested barrel files to improve tree-shaking and avoid accidental circular dependencies
- Updated dependencies [c53d926]
- Updated dependencies [0decc23]
  - @pagopa/io-wallet-utils@1.3.0

## 1.2.1

### Patch Changes

- 09a60bc: fix remove x5c handling from getUsedJsonWebKey function
  - @pagopa/io-wallet-oauth2@1.2.1
  - @pagopa/io-wallet-utils@1.2.1

## 1.2.0

### Minor Changes

- 32a8f92: feat: upgrade zod library to v4

### Patch Changes

- Updated dependencies [32a8f92]
- Updated dependencies [586cb5e]
  - @pagopa/io-wallet-oauth2@1.2.0
  - @pagopa/io-wallet-utils@1.2.0

## 1.1.2

### Patch Changes

- a76b6ab: Fix key_attestations_required structure
  - @pagopa/io-wallet-utils@1.1.2

## 1.1.1

### Patch Changes

- 88300a3: refactor: refactors the oid-federation package to remove dependencies on @openid-federation/core by re-implementing schemas, types, and utility functions locally
  - @pagopa/io-wallet-utils@1.1.1

## 1.1.0

### Minor Changes

- 1eda2cf: Enhance fetch metadata to support for IT-Wallet v1.0

### Patch Changes

- Updated dependencies [e4eca58]
  - @pagopa/io-wallet-utils@1.1.0

## 1.0.0

### Patch Changes

- Updated dependencies [752dbb0]
- Updated dependencies [e450ab5]
  - @pagopa/io-wallet-utils@1.0.0

## 0.7.7

### Patch Changes

- 77ee405: Update import paths and bump @openid-federation/core version

## 0.7.6

### Patch Changes

- c5c5737: Fix NPM publish workflow

## 0.7.5

## 0.7.4

## 0.7.3

## 0.7.2

## 0.7.1

## 0.7.0

## 0.6.2

## 0.6.1

### Patch Changes

- cead548: Remove iss/sub equality validation in Entity Configuration

## 0.6.0

## 0.5.1

## 0.5.0

### Patch Changes

- 8ecf5ec: Add x5c support to JWK schema and refactor getUsedJsonWebKey

## 0.4.2

### Patch Changes

- 936caa4: Fix TypeScript type resolution by correcting package.json exports

## 0.4.1

### Patch Changes

- 7356f00: Fix publish public to npm

## 0.4.0
