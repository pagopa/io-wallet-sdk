# @pagopa/io-wallet-oid4vp

## 2.1.2

### Patch Changes

- 8daf5a7: Changed credential response schema to prevent parser from throwing error when unrecognised parameters are present at top level object
- Updated dependencies [8daf5a7]
  - @pagopa/io-wallet-oid-federation@2.1.2
  - @pagopa/io-wallet-oauth2@2.1.2
  - @pagopa/io-wallet-utils@2.1.2

## 2.1.1

### Patch Changes

- 033c485: Modified OID4VCI APTITUDE parsers to filter out credential configurations using legacy `vc+sd-jwt` identifiers instead of throwing an error
- Updated dependencies [033c485]
  - @pagopa/io-wallet-oid-federation@2.1.1
  - @pagopa/io-wallet-oauth2@2.1.1
  - @pagopa/io-wallet-utils@2.1.1

## 2.1.0

### Minor Changes

- 50a99f4: - `oid-federation` : added APTITUDE schemas for `openid-credential-issuer` and `oauth-authorization-server`.
  - `oid4vci` : introduced `fetchMetadataAptitude` method that behaves as `fetchMetadataV1_4` with the only differences being the new parser uses the newly added APTITUDE schemes and that the fallback case, in case `authorization_servers` is missing from the `openid-credential-issuer` metadata, before assuming `oauth_authorization_server` metadata is inlined in the issuer config, tries to retrieve it from the `.well-known/oauth-authorization-server` endpoint of the issuer.

### Patch Changes

- Updated dependencies [50a99f4]
  - @pagopa/io-wallet-oid-federation@2.1.0
  - @pagopa/io-wallet-oauth2@2.1.0
  - @pagopa/io-wallet-utils@2.1.0

## 2.0.2

### Patch Changes

- 939581c: fixed validateCredentialOffer signature types
- Updated dependencies [939581c]
  - @pagopa/io-wallet-oid-federation@2.0.2
  - @pagopa/io-wallet-oauth2@2.0.2
  - @pagopa/io-wallet-utils@2.0.2

## 2.0.1

### Patch Changes

- c930e01: fixed oid4vci type export for APTITUDE
- Updated dependencies [c930e01]
  - @pagopa/io-wallet-oid-federation@2.0.1
  - @pagopa/io-wallet-oauth2@2.0.1
  - @pagopa/io-wallet-utils@2.0.1

## 2.0.0

### Major Changes

- 2f41ad1: Removal of the oid4vc-ts external dependency from the monorepo, replacing it with internal implementations across all packages.
- e4c522d: This release includes features development for APTITUDE specs (pre-auth grant support).

### Patch Changes

- Updated dependencies [2f41ad1]
- Updated dependencies [e4c522d]
  - @pagopa/io-wallet-oid-federation@2.0.0
  - @pagopa/io-wallet-oauth2@2.0.0
  - @pagopa/io-wallet-utils@2.0.0

## 1.5.8

### Patch Changes

- Updated dependencies [b12ccc4]
  - @pagopa/io-wallet-oid-federation@1.5.8
  - @pagopa/io-wallet-oauth2@1.5.8
  - @pagopa/io-wallet-utils@1.5.8

## 1.5.7

### Patch Changes

- 530d96b: Alignement of SDK V1_4 to ITW specs 1.4.6
- Updated dependencies [530d96b]
  - @pagopa/io-wallet-oauth2@1.5.7
  - @pagopa/io-wallet-oid-federation@1.5.7
  - @pagopa/io-wallet-utils@1.5.7

## 1.5.6

### Patch Changes

- Updated dependencies [fd73233]
  - @pagopa/io-wallet-oid-federation@1.5.6
  - @pagopa/io-wallet-oauth2@1.5.6
  - @pagopa/io-wallet-utils@1.5.6

## 1.5.5

### Patch Changes

- bc85627:
  - @pagopa/io-wallet-oauth2@1.5.5
  - @pagopa/io-wallet-oid-federation@1.5.5
  - @pagopa/io-wallet-utils@1.5.5

## 1.5.4

### Patch Changes

- 33be7d5: Backport the IT-Wallet 1.4.4 LTS conditional `x5c` Request Object rule to OID4VP SDK profiles V1_3 and V1_4, allowing federation signers when `client_id` uses `openid_federation` while preserving x5c requirements for `x509_hash`.
- Updated dependencies [c8c5d65]
- Updated dependencies [45a3616]
  - @pagopa/io-wallet-oid-federation@1.5.4
  - @pagopa/io-wallet-oauth2@1.5.4
  - @pagopa/io-wallet-utils@1.5.4

## 1.5.3

### Patch Changes

- 636cf4b: fix: replace bare workspace: with workspace:\* for correct npm publish resolution
- Updated dependencies [636cf4b]
  - @pagopa/io-wallet-oid-federation@1.5.3
  - @pagopa/io-wallet-oauth2@1.5.3
  - @pagopa/io-wallet-utils@1.5.3

## 1.5.2

### Patch Changes

- @pagopa/io-wallet-oauth2@1.5.2
- @pagopa/io-wallet-oid-federation@1.5.2
- @pagopa/io-wallet-utils@1.5.2

## 1.5.1

### Patch Changes

- Updated dependencies [9bdfaea]
  - @pagopa/io-wallet-oid-federation@1.5.1
  - @pagopa/io-wallet-oauth2@1.5.1
  - @pagopa/io-wallet-utils@1.5.1

## 1.5.0

### Patch Changes

- Updated dependencies [0774f2b]
  - @pagopa/io-wallet-oauth2@1.5.0
  - @pagopa/io-wallet-oid-federation@1.5.0
  - @pagopa/io-wallet-utils@1.5.0

## 1.4.2

### Patch Changes

- Updated dependencies [5486f3a]
- Updated dependencies [2b10c70]
  - @pagopa/io-wallet-oid-federation@1.4.2
  - @pagopa/io-wallet-oauth2@1.4.2
  - @pagopa/io-wallet-utils@1.4.2

## 1.4.1

### Patch Changes

- 24d0cd7: Implement version-aware dispatchers for improved version handling
- e6e8c5f: Implement client_metadata handling for OpenID4VP authorization responses IT Wallet 1.4
- 0209725: Added/completed JSDoc for public callable APIs reachable from package entrypoints across and trimmed packages readme to high-level overview
- 866eac2: make state field optional in OpenID4VP authorization request payload
- 6b47042: feat(oid4vp): extend extractClientIdPrefix to return clientId and prefix
- Updated dependencies [24d0cd7]
- Updated dependencies [0209725]
  - @pagopa/io-wallet-oid-federation@1.4.1
  - @pagopa/io-wallet-oauth2@1.4.1
  - @pagopa/io-wallet-utils@1.4.1

## 1.4.0

### Patch Changes

- ee0754c: chore(sec): fix security issues identified by dependency auditing by updating development dependencies
- Updated dependencies [f78b0e9]
- Updated dependencies [ce16379]
- Updated dependencies [ee0754c]
- Updated dependencies [10651ef]
  - @pagopa/io-wallet-oauth2@1.4.0
  - @pagopa/io-wallet-oid-federation@1.4.0
  - @pagopa/io-wallet-utils@1.4.0

## 1.3.0

### Patch Changes

- 0decc23: refactor: remove nested barrel files to improve tree-shaking and avoid accidental circular dependencies
- Updated dependencies [c53d926]
- Updated dependencies [66e7f8b]
- Updated dependencies [0decc23]
  - @pagopa/io-wallet-oauth2@1.3.0
  - @pagopa/io-wallet-utils@1.3.0
  - @pagopa/io-wallet-oid-federation@1.3.0

## 1.2.1

### Patch Changes

- Updated dependencies [09a60bc]
  - @pagopa/io-wallet-oid-federation@1.2.1
  - @pagopa/io-wallet-oauth2@1.2.1
  - @pagopa/io-wallet-utils@1.2.1

## 1.2.0

### Minor Changes

- 32a8f92: feat: upgrade zod library to v4

### Patch Changes

- 586cb5e: fix: add local JWT signer header mapping aligned with IT Wallet spec
  refactor: ensuring compile-time enforcement in OID4VP createAuthorizationRequest of allowed signer types for each IT Wallet spec version
- Updated dependencies [32a8f92]
- Updated dependencies [586cb5e]
  - @pagopa/io-wallet-oid-federation@1.2.0
  - @pagopa/io-wallet-oauth2@1.2.0
  - @pagopa/io-wallet-utils@1.2.0

## 1.1.2

### Patch Changes

- Updated dependencies [a76b6ab]
  - @pagopa/io-wallet-oid-federation@1.1.2
  - @pagopa/io-wallet-oauth2@1.1.2
  - @pagopa/io-wallet-utils@1.1.2

## 1.1.1

### Patch Changes

- Updated dependencies [88300a3]
  - @pagopa/io-wallet-oid-federation@1.1.1
  - @pagopa/io-wallet-oauth2@1.1.1
  - @pagopa/io-wallet-utils@1.1.1

## 1.1.0

### Minor Changes

- 8707488: feat: add createAuthorizationRequest utility function
- 6e681d7: feat: add oid4vp parseAuthorizationResponse utility function

### Patch Changes

- Updated dependencies [8278fb5]
- Updated dependencies [e4eca58]
- Updated dependencies [1eda2cf]
  - @pagopa/io-wallet-oauth2@1.1.0
  - @pagopa/io-wallet-utils@1.1.0
  - @pagopa/io-wallet-oid-federation@1.1.0

## 1.0.0

### Patch Changes

- Updated dependencies [aa144b1]
- Updated dependencies [5b625e6]
- Updated dependencies [752dbb0]
- Updated dependencies [6e19722]
- Updated dependencies [086c33e]
- Updated dependencies [fcf91a5]
- Updated dependencies [e450ab5]
- Updated dependencies [259f790]
  - @pagopa/io-wallet-oauth2@1.0.0
  - @pagopa/io-wallet-utils@1.0.0
  - @pagopa/io-wallet-oid-federation@1.0.0

## 0.7.7

### Patch Changes

- Updated dependencies [77ee405]
  - @pagopa/io-wallet-oid-federation@0.7.7
  - @pagopa/io-wallet-utils@0.7.7

## 0.7.6

### Patch Changes

- c5c5737: Fix NPM publish workflow
- Updated dependencies [c5c5737]
  - @pagopa/io-wallet-oid-federation@0.7.6
  - @pagopa/io-wallet-utils@0.7.6

## 0.7.5

### Patch Changes

- @pagopa/io-wallet-oid-federation@0.7.5
- @pagopa/io-wallet-utils@0.7.5

## 0.7.4

### Patch Changes

- 8c40305: Expose jwt header in parseAuthorizeRequest
- 1a692a8: fix redirect_uri schema to be optional
  - @pagopa/io-wallet-oid-federation@0.7.4
  - @pagopa/io-wallet-utils@0.7.4

## 0.7.3

### Patch Changes

- a979b82: Make signer optional in CreateAuthorizationResponseOptions
  - @pagopa/io-wallet-oid-federation@0.7.3
  - @pagopa/io-wallet-utils@0.7.3

## 0.7.2

### Patch Changes

- 8d383be: Improve error messaging and enhance module exports
  - @pagopa/io-wallet-oid-federation@0.7.2
  - @pagopa/io-wallet-utils@0.7.2

## 0.7.1

### Patch Changes

- 5d2e6df: Implement client_id prefix extraction and enhance Request object handling
  - @pagopa/io-wallet-oid-federation@0.7.1
  - @pagopa/io-wallet-utils@0.7.1

## 0.7.0

### Minor Changes

- f6d86e5: feat(oid4vp): [WLEO-652] add fetchAuthorizationRequest utility

### Patch Changes

- b84d8c2: Align Request Object with IT specs 1.3.0
  - @pagopa/io-wallet-oid-federation@0.7.0
  - @pagopa/io-wallet-utils@0.7.0

## 0.6.2

### Patch Changes

- @pagopa/io-wallet-oid-federation@0.6.2
- @pagopa/io-wallet-utils@0.6.2

## 0.6.1

### Patch Changes

- aaae8bb: Add OAuth authorization request JWT header validation
- Updated dependencies [cead548]
  - @pagopa/io-wallet-oid-federation@0.6.1
  - @pagopa/io-wallet-utils@0.6.1

## 0.6.0

### Patch Changes

- Updated dependencies [b2a7475]
  - @pagopa/io-wallet-utils@0.6.0
  - @pagopa/io-wallet-oid-federation@0.6.0

## 0.5.1

### Patch Changes

- @pagopa/io-wallet-oid-federation@0.5.1

## 0.5.0

### Patch Changes

- b08028e: Add type modifier to type-only exports in oauth2 package
- Updated dependencies [8ecf5ec]
  - @pagopa/io-wallet-oid-federation@0.5.0

## 0.4.2

### Patch Changes

- 936caa4: Fix TypeScript type resolution by correcting package.json exports

## 0.4.1

### Patch Changes

- 7356f00: Fix publish public to npm

## 0.4.0
