# @pagopa/io-wallet-utils

## 2.1.2

### Patch Changes

- 8daf5a7: Changed credential response schema to prevent parser from throwing error when unrecognised parameters are present at top level object

## 2.1.1

### Patch Changes

- 033c485: Modified OID4VCI APTITUDE parsers to filter out credential configurations using legacy `vc+sd-jwt` identifiers instead of throwing an error

## 2.1.0

### Minor Changes

- 50a99f4: - `oid-federation` : added APTITUDE schemas for `openid-credential-issuer` and `oauth-authorization-server`.
  - `oid4vci` : introduced `fetchMetadataAptitude` method that behaves as `fetchMetadataV1_4` with the only differences being the new parser uses the newly added APTITUDE schemes and that the fallback case, in case `authorization_servers` is missing from the `openid-credential-issuer` metadata, before assuming `oauth_authorization_server` metadata is inlined in the issuer config, tries to retrieve it from the `.well-known/oauth-authorization-server` endpoint of the issuer.

## 2.0.2

### Patch Changes

- 939581c: fixed validateCredentialOffer signature types

## 2.0.1

### Patch Changes

- c930e01: fixed oid4vci type export for APTITUDE

## 2.0.0

### Major Changes

- 2f41ad1: Removal of the oid4vc-ts external dependency from the monorepo, replacing it with internal implementations across all packages.
- e4c522d: This release includes features development for APTITUDE specs (pre-auth grant support).

## 1.5.8

## 1.5.7

### Patch Changes

- 530d96b: Alignement of SDK V1_4 to ITW specs 1.4.6

## 1.5.6

## 1.5.5

## 1.5.4

## 1.5.3

## 1.5.2

## 1.5.1

## 1.5.0

## 1.4.2

## 1.4.1

### Patch Changes

- 24d0cd7: Implement version-aware dispatchers for improved version handling
- 0209725: Added/completed JSDoc for public callable APIs reachable from package entrypoints across and trimmed packages readme to high-level overview

## 1.4.0

### Patch Changes

- ee0754c: chore(sec): fix security issues identified by dependency auditing by updating development dependencies

## 1.3.0

### Minor Changes

- c53d926: feat: Add support for Wallet Attestation v1.4 with validation and tests

### Patch Changes

- 0decc23: refactor: remove nested barrel files to improve tree-shaking and avoid accidental circular dependencies

## 1.2.1

## 1.2.0

### Minor Changes

- 32a8f92: feat: upgrade zod library to v4

## 1.1.2

## 1.1.1

## 1.1.0

### Patch Changes

- e4eca58: refactor(utils): Improve type safety and type parameterization to IoWalletSdkConfig

## 1.0.0

### Major Changes

- e450ab5: Add support for IT-Wallet v1.0 and v1.3 credential request flows

### Minor Changes

- 752dbb0: Add parseAuthorizationRequest and parsePushedAuthorizationRequest

## 0.7.7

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

## 0.6.0

### Minor Changes

- b2a7475: Add credential request implementation

## 0.5.1

## 0.5.0

## 0.4.2

### Patch Changes

- 936caa4: Fix TypeScript type resolution by correcting package.json exports

## 0.4.1

### Patch Changes

- 7356f00: Fix publish public to npm

## 0.4.0
