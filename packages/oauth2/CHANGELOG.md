# @pagopa/io-wallet-oauth2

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
- 3fdfe17: fix: PAR Request Object `iss` is always the `client_id` (all versions, as required by the specs); Token Response for `V1_4` (specs 1.4.7) and `V1_5` requires `token_type: DPoP` and `authorization_details` with `credential_identifiers`, in both `fetchTokenResponse` and `createAccessTokenResponse` (new optional `config`)

### Patch Changes

- c34caf7: fix: Enforce HTTPS response URIs and fix dependency vulnerabilities
- 2b94338: fix(oauth2): reject authorization codes at expiration
- 3fdfe17: fix: auto-generated PAR `state` is hex-encoded (alphanumeric) for all spec versions, as required by the specs; `V1_5` Wallet Attestation lifetime must be strictly less than 24 hours
- Updated dependencies [3fdfe17]
- Updated dependencies [0653d64]
  - @pagopa/io-wallet-utils@2.0.0

## 1.5.8

### Patch Changes

- Updated dependencies [b12ccc4]
  - @pagopa/io-wallet-oid-federation@1.5.8
  - @pagopa/io-wallet-utils@1.5.8

## 1.5.7

### Patch Changes

- 530d96b: Alignement of SDK V1_4 to ITW specs 1.4.6
- Updated dependencies [530d96b]
  - @pagopa/io-wallet-oid-federation@1.5.7
  - @pagopa/io-wallet-utils@1.5.7

## 1.5.6

### Patch Changes

- Updated dependencies [fd73233]
  - @pagopa/io-wallet-oid-federation@1.5.6
  - @pagopa/io-wallet-utils@1.5.6

## 1.5.5

### Patch Changes

- @pagopa/io-wallet-oid-federation@1.5.5
- @pagopa/io-wallet-utils@1.5.5

## 1.5.4

### Patch Changes

- 45a3616: Generate DPoP-bound Refresh Token
- Updated dependencies [c8c5d65]
  - @pagopa/io-wallet-oid-federation@1.5.4
  - @pagopa/io-wallet-utils@1.5.4

## 1.5.3

### Patch Changes

- Updated dependencies [636cf4b]
  - @pagopa/io-wallet-oid-federation@1.5.3
  - @pagopa/io-wallet-utils@1.5.3

## 1.5.2

### Patch Changes

- @pagopa/io-wallet-oid-federation@1.5.2
- @pagopa/io-wallet-utils@1.5.2

## 1.5.1

### Patch Changes

- Updated dependencies [9bdfaea]
  - @pagopa/io-wallet-oid-federation@1.5.1
  - @pagopa/io-wallet-utils@1.5.1

## 1.5.0

### Minor Changes

- 0774f2b: Refined credential offer related functionalities by:
  - adding the issuerState optional field in create-authorization-request in the oauth2 package.
  - adding checks of the offer's authorization_server field.
  - adding support for ITW v1.4 offer,
  - adding the authorization_server field to fetch the metadata from the issuer-suggested server in case of a credential offer flow.
  - improving the `fetchMetadata` federation path by making it fetch another OID-FED EC in case the `openid-credential-issuer.authorization_servers` is present and doesn't specify the issuer itself.

### Patch Changes

- @pagopa/io-wallet-oid-federation@1.5.0
- @pagopa/io-wallet-utils@1.5.0

## 1.4.2

### Patch Changes

- Updated dependencies [5486f3a]
- Updated dependencies [2b10c70]
  - @pagopa/io-wallet-oid-federation@1.4.2
  - @pagopa/io-wallet-utils@1.4.2

## 1.4.1

### Patch Changes

- 24d0cd7: Implement version-aware dispatchers for improved version handling
- 0209725: Added/completed JSDoc for public callable APIs reachable from package entrypoints across and trimmed packages readme to high-level overview
- Updated dependencies [24d0cd7]
- Updated dependencies [0209725]
  - @pagopa/io-wallet-oid-federation@1.4.1
  - @pagopa/io-wallet-utils@1.4.1

## 1.4.0

### Minor Changes

- f78b0e9: fix(oauth2): remove response_mode from authorization request v1.3
- ce16379: fix(oauth2): align client attestation PoP JWT payload with IT-Wallet specs

  Adds a local IT-Wallet client attestation PoP JWT schema, keeps `exp` optional for v1.3 and v1.4 PoP JWTs, and restricts accepted PoP signing algorithms to ES256, ES384, and ES512.

- 10651ef: Use the RFC 7638 DPoP JWK thumbprint as the Wallet Attestation JWT `sub` claim.

### Patch Changes

- ee0754c: chore(sec): fix security issues identified by dependency auditing by updating development dependencies
- Updated dependencies [ee0754c]
  - @pagopa/io-wallet-oid-federation@1.4.0
  - @pagopa/io-wallet-utils@1.4.0

## 1.3.0

### Minor Changes

- c53d926: feat: Add support for Wallet Attestation v1.4 with validation and tests

### Patch Changes

- 66e7f8b: fix(oauth2): use IT-Wallet authorization metadata types
- 0decc23: refactor: remove nested barrel files to improve tree-shaking and avoid accidental circular dependencies
- Updated dependencies [c53d926]
- Updated dependencies [0decc23]
  - @pagopa/io-wallet-utils@1.3.0
  - @pagopa/io-wallet-oid-federation@1.3.0

## 1.2.1

### Patch Changes

- @pagopa/io-wallet-utils@1.2.1

## 1.2.0

### Minor Changes

- 32a8f92: feat: upgrade zod library to v4

### Patch Changes

- 586cb5e: fix: add local JWT signer header mapping aligned with IT Wallet spec
  refactor: ensuring compile-time enforcement in OID4VP createAuthorizationRequest of allowed signer types for each IT Wallet spec version
- Updated dependencies [32a8f92]
  - @pagopa/io-wallet-utils@1.2.0

## 1.1.2

### Patch Changes

- @pagopa/io-wallet-utils@1.1.2

## 1.1.1

### Patch Changes

- @pagopa/io-wallet-utils@1.1.1

## 1.1.0

### Minor Changes

- 8278fb5: feat: add createJarRequest utility function

### Patch Changes

- Updated dependencies [e4eca58]
  - @pagopa/io-wallet-utils@1.1.0

## 1.0.0

### Minor Changes

- aa144b1: add client authentications utility functions
- 752dbb0: Add parseAuthorizationRequest and parsePushedAuthorizationRequest
- 6e19722: Add verifyPushedAuthorizationRequest and verifyAuthorizationRequest features
- 086c33e: add isClientAttestationSupported utility function
- fcf91a5: add parseAccessTokenRequest utility
- 259f790: add verifyAuthorizationCodeTokenRequest utility function

### Patch Changes

- 5b625e6: fix: refactoring WalletProvider and remove unused config option from createWalletAttestationJwt methods in v1.0 and v1.3 branches
- Updated dependencies [752dbb0]
- Updated dependencies [e450ab5]
  - @pagopa/io-wallet-utils@1.0.0

## 0.7.7

### Patch Changes

- @pagopa/io-wallet-utils@0.7.7

## 0.7.6

### Patch Changes

- c5c5737: Fix NPM publish workflow
- Updated dependencies [c5c5737]
  - @pagopa/io-wallet-utils@0.7.6

## 0.7.5

### Patch Changes

- @pagopa/io-wallet-utils@0.7.5

## 0.7.4

### Patch Changes

- f448bc5: Add pkceCodeVerifier to createPushedAuthorizationRequest response
  - @pagopa/io-wallet-utils@0.7.4

## 0.7.3

### Patch Changes

- @pagopa/io-wallet-utils@0.7.3

## 0.7.2

### Patch Changes

- 1f00123: Add dPoP support to FetchTokenResponseOptions
  - @pagopa/io-wallet-utils@0.7.2

## 0.7.1

### Patch Changes

- @pagopa/io-wallet-utils@0.7.1

## 0.7.0

### Patch Changes

- @pagopa/io-wallet-utils@0.7.0

## 0.6.2

### Patch Changes

- e0af6dc: Export JWE encryption types from oauth2 package
  - @pagopa/io-wallet-utils@0.6.2

## 0.6.1

### Patch Changes

- b2fc74d: fix: Make authorization_details and scope optional with validation
  - @pagopa/io-wallet-utils@0.6.1

## 0.6.0

### Minor Changes

- b2a7475: Add credential request implementation

### Patch Changes

- Updated dependencies [b2a7475]
  - @pagopa/io-wallet-utils@0.6.0

## 0.5.1

### Patch Changes

- c9e7651: Fix: client_id query param in PAR request
  - @pagopa/io-wallet-utils@0.5.1

## 0.5.0

### Minor Changes

- a673538: Add access token request and response handling with DPoP support
- 6331820: Create dpop with access token

### Patch Changes

- b08028e: Add type modifier to type-only exports in oauth2 package
  - @pagopa/io-wallet-utils@0.5.0

## 0.4.2

### Patch Changes

- 936caa4: Fix TypeScript type resolution by correcting package.json exports
- Updated dependencies [936caa4]
  - @pagopa/io-wallet-utils@0.4.2

## 0.4.1

### Patch Changes

- 7356f00: Fix publish public to npm
- Updated dependencies [7356f00]
  - @pagopa/io-wallet-utils@0.4.1

## 0.4.0

### Minor Changes

- 1d371c2: Added createClientAttestationPopJwt that generates a PoP JWT bound to a client attestation

### Patch Changes

- @pagopa/io-wallet-utils@0.4.0
