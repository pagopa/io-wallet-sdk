# @pagopa/io-wallet-oid4vci

## 2.1.1

### Patch Changes

- @pagopa/io-wallet-oauth2@2.1.1
- @pagopa/io-wallet-oid-federation@2.1.1
- @pagopa/io-wallet-oid4vp@2.1.1
- @pagopa/io-wallet-utils@2.1.1

## 2.1.0

### Minor Changes

- 591a8d0: feat: add wallet-side Deferred Endpoint (`fetchDeferredCredentialResponse`, `createDeferredCredentialRequest`) and Notification Endpoint (`sendNotification`, `createNotificationRequest`) support for IT-Wallet specs `V1_4` (1.4.7) and `V1_5`, with `DeferredCredentialError` / `NotificationError` exposing the Issuer `errorCode`

### Patch Changes

- @pagopa/io-wallet-oauth2@2.1.0
- @pagopa/io-wallet-oid-federation@2.1.0
- @pagopa/io-wallet-oid4vp@2.1.0
- @pagopa/io-wallet-utils@2.1.0

## 2.0.1

### Patch Changes

- @pagopa/io-wallet-oauth2@2.0.1
- @pagopa/io-wallet-oid-federation@2.0.1
- @pagopa/io-wallet-oid4vp@2.0.1
- @pagopa/io-wallet-utils@2.0.1

## 2.0.0

### Major Changes

- 0653d64: Removal of the oid4vc-ts external dependency from the monorepo, replacing it with internal implementations across all packages.

### Minor Changes

- 3fdfe17: feat: add IT-Wallet specs V1_5 (signed Credential Issuer metadata, PAR Request Object `typ`/`iss`/`exp`, client attestation PoP `iss` thumbprint, Wallet Attestation v1.5, token response `credential_identifiers`, metadata `parent_credentials`, Key Attestation v1.5 with `key_storage_status` and x5c trust)

### Patch Changes

- c34caf7: fix: Enforce HTTPS response URIs and fix dependency vulnerabilities
- Updated dependencies [66ed113]
- Updated dependencies [02cb6e1]
- Updated dependencies [3fdfe17]
- Updated dependencies [c34caf7]
- Updated dependencies [2b94338]
- Updated dependencies [3fdfe17]
- Updated dependencies [3fdfe17]
- Updated dependencies [0653d64]
  - @pagopa/io-wallet-oauth2@2.0.0
  - @pagopa/io-wallet-oid-federation@2.0.0
  - @pagopa/io-wallet-oid4vp@2.0.0
  - @pagopa/io-wallet-utils@2.0.0

## 1.5.8

### Patch Changes

- Updated dependencies [b12ccc4]
  - @pagopa/io-wallet-oid-federation@1.5.8
  - @pagopa/io-wallet-oauth2@1.5.8
  - @pagopa/io-wallet-oid4vp@1.5.8
  - @pagopa/io-wallet-utils@1.5.8

## 1.5.7

### Patch Changes

- 530d96b: Alignement of SDK V1_4 to ITW specs 1.4.6
- Updated dependencies [530d96b]
  - @pagopa/io-wallet-oauth2@1.5.7
  - @pagopa/io-wallet-oid-federation@1.5.7
  - @pagopa/io-wallet-oid4vp@1.5.7
  - @pagopa/io-wallet-utils@1.5.7

## 1.5.6

### Patch Changes

- Updated dependencies [fd73233]
  - @pagopa/io-wallet-oid-federation@1.5.6
  - @pagopa/io-wallet-oauth2@1.5.6
  - @pagopa/io-wallet-oid4vp@1.5.6
  - @pagopa/io-wallet-utils@1.5.6

## 1.5.5

### Patch Changes

- Updated dependencies [bc85627]
  - @pagopa/io-wallet-oid4vp@1.5.5
  - @pagopa/io-wallet-oauth2@1.5.5
  - @pagopa/io-wallet-oid-federation@1.5.5
  - @pagopa/io-wallet-utils@1.5.5

## 1.5.4

### Patch Changes

- c8c5d65: Support Wallet Solution metadata conforming to v1.4
- Updated dependencies [33be7d5]
- Updated dependencies [c8c5d65]
- Updated dependencies [45a3616]
  - @pagopa/io-wallet-oid4vp@1.5.4
  - @pagopa/io-wallet-oid-federation@1.5.4
  - @pagopa/io-wallet-oauth2@1.5.4
  - @pagopa/io-wallet-utils@1.5.4

## 1.5.3

### Patch Changes

- bb7ab56: feat(oid4vci): Add InvalidDpopProofError for handling invalid DPoP proof headers
- Updated dependencies [636cf4b]
  - @pagopa/io-wallet-oid-federation@1.5.3
  - @pagopa/io-wallet-oid4vp@1.5.3
  - @pagopa/io-wallet-oauth2@1.5.3
  - @pagopa/io-wallet-utils@1.5.3

## 1.5.2

### Patch Changes

- 84d98e0: - Added scope?: never to ExtractGrantDetailsResultV1_4
  - Made credentialIssuerMetadata mandatory in BaseValidateCredentialOfferOptions
  - Removed inline substitution of oauth_authorization_servers with the one of the external authorizationServer in the issuer EC returned by fetchMetadata.
- f39c741: fix: allow credential-offer APIs to accept runtime-selected IoWalletSdkConfig values
  - @pagopa/io-wallet-oauth2@1.5.2
  - @pagopa/io-wallet-oid-federation@1.5.2
  - @pagopa/io-wallet-oid4vp@1.5.2
  - @pagopa/io-wallet-utils@1.5.2

## 1.5.1

### Patch Changes

- Updated dependencies [9bdfaea]
  - @pagopa/io-wallet-oid-federation@1.5.1
  - @pagopa/io-wallet-oauth2@1.5.1
  - @pagopa/io-wallet-oid4vp@1.5.1
  - @pagopa/io-wallet-utils@1.5.1

## 1.5.0

### Minor Changes

- 41b4120: Add batch proof JWK uniqueness validation to credential request parsing
- 0774f2b: Refined credential offer related functionalities by:
  - adding the issuerState optional field in create-authorization-request in the oauth2 package.
  - adding checks of the offer's authorization_server field.
  - adding support for ITW v1.4 offer,
  - adding the authorization_server field to fetch the metadata from the issuer-suggested server in case of a credential offer flow.
  - improving the `fetchMetadata` federation path by making it fetch another OID-FED EC in case the `openid-credential-issuer.authorization_servers` is present and doesn't specify the issuer itself.

### Patch Changes

- Updated dependencies [0774f2b]
  - @pagopa/io-wallet-oauth2@1.5.0
  - @pagopa/io-wallet-oid-federation@1.5.0
  - @pagopa/io-wallet-oid4vp@1.5.0
  - @pagopa/io-wallet-utils@1.5.0

## 1.4.2

### Patch Changes

- Updated dependencies [5486f3a]
- Updated dependencies [2b10c70]
  - @pagopa/io-wallet-oid-federation@1.4.2
  - @pagopa/io-wallet-oauth2@1.4.2
  - @pagopa/io-wallet-oid4vp@1.4.2
  - @pagopa/io-wallet-utils@1.4.2

## 1.4.1

### Patch Changes

- 24d0cd7: Implement version-aware dispatchers for improved version handling
- 0209725: Added/completed JSDoc for public callable APIs reachable from package entrypoints across and trimmed packages readme to high-level overview
- Updated dependencies [24d0cd7]
- Updated dependencies [e6e8c5f]
- Updated dependencies [0209725]
- Updated dependencies [866eac2]
- Updated dependencies [6b47042]
  - @pagopa/io-wallet-oid-federation@1.4.1
  - @pagopa/io-wallet-oauth2@1.4.1
  - @pagopa/io-wallet-oid4vp@1.4.1
  - @pagopa/io-wallet-utils@1.4.1

## 1.4.0

### Minor Changes

- 10651ef: Use the RFC 7638 DPoP JWK thumbprint as the Wallet Attestation JWT `sub` claim.

### Patch Changes

- ee0754c: chore(sec): fix security issues identified by dependency auditing by updating development dependencies
- Updated dependencies [f78b0e9]
- Updated dependencies [ce16379]
- Updated dependencies [ee0754c]
- Updated dependencies [10651ef]
  - @pagopa/io-wallet-oauth2@1.4.0
  - @pagopa/io-wallet-oid-federation@1.4.0
  - @pagopa/io-wallet-oid4vp@1.4.0
  - @pagopa/io-wallet-utils@1.4.0

## 1.3.0

### Minor Changes

- c53d926: feat: Add support for Wallet Attestation v1.4 with validation and tests

### Patch Changes

- 0decc23: refactor: remove nested barrel files to improve tree-shaking and avoid accidental circular dependencies
- a499d0b: fix: refine CredentialRequestV1_3 type to use variadic tuple
- Updated dependencies [c53d926]
- Updated dependencies [66e7f8b]
- Updated dependencies [0decc23]
  - @pagopa/io-wallet-oauth2@1.3.0
  - @pagopa/io-wallet-utils@1.3.0
  - @pagopa/io-wallet-oid-federation@1.3.0
  - @pagopa/io-wallet-oid4vp@1.3.0

## 1.2.1

### Patch Changes

- Updated dependencies [09a60bc]
  - @pagopa/io-wallet-oid-federation@1.2.1
  - @pagopa/io-wallet-oauth2@1.2.1
  - @pagopa/io-wallet-oid4vp@1.2.1
  - @pagopa/io-wallet-utils@1.2.1

## 1.2.0

### Minor Changes

- 32a8f92: feat: upgrade zod library to v4
- 5840e8e: feat(oid4vci): parse DPoP access token from credential requests

### Patch Changes

- Updated dependencies [32a8f92]
- Updated dependencies [586cb5e]
  - @pagopa/io-wallet-oid-federation@1.2.0
  - @pagopa/io-wallet-oauth2@1.2.0
  - @pagopa/io-wallet-oid4vp@1.2.0
  - @pagopa/io-wallet-utils@1.2.0

## 1.1.2

### Patch Changes

- Updated dependencies [a76b6ab]
  - @pagopa/io-wallet-oid-federation@1.1.2
  - @pagopa/io-wallet-oauth2@1.1.2
  - @pagopa/io-wallet-oid4vp@1.1.2
  - @pagopa/io-wallet-utils@1.1.2

## 1.1.1

### Patch Changes

- Updated dependencies [88300a3]
  - @pagopa/io-wallet-oid-federation@1.1.1
  - @pagopa/io-wallet-oauth2@1.1.1
  - @pagopa/io-wallet-oid4vp@1.1.1
  - @pagopa/io-wallet-utils@1.1.1

## 1.1.0

### Minor Changes

- c140b3e: feat: add verifyCredentialRequestJwtProof utility function
- 3ec48ea: feat: add createCredentialResponse utility function
- e033719: feat: add parseCredentialRequest utility function
- 1eda2cf: Enhance fetch metadata to support for IT-Wallet v1.0

### Patch Changes

- Updated dependencies [8707488]
- Updated dependencies [8278fb5]
- Updated dependencies [6e681d7]
- Updated dependencies [e4eca58]
- Updated dependencies [1eda2cf]
  - @pagopa/io-wallet-oid4vp@1.1.0
  - @pagopa/io-wallet-oauth2@1.1.0
  - @pagopa/io-wallet-utils@1.1.0
  - @pagopa/io-wallet-oid-federation@1.1.0

## 1.0.0

### Major Changes

- e450ab5: Add support for IT-Wallet v1.0 and v1.3 credential request flows

### Minor Changes

- 9b3971d: Add fetchMetadata function for OID4VCI issuer discovery with federation-first strategy

### Patch Changes

- 5b625e6: fix: refactoring WalletProvider and remove unused config option from createWalletAttestationJwt methods in v1.0 and v1.3 branches
- 0a84ff2: add credential response schema for spec 1.3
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
  - @pagopa/io-wallet-oid4vp@1.0.0

## 0.7.7

### Patch Changes

- @pagopa/io-wallet-oauth2@0.7.7
- @pagopa/io-wallet-oid4vp@0.7.7
- @pagopa/io-wallet-utils@0.7.7

## 0.7.6

### Patch Changes

- c5c5737: Fix NPM publish workflow
- Updated dependencies [c5c5737]
  - @pagopa/io-wallet-oauth2@0.7.6
  - @pagopa/io-wallet-oid4vp@0.7.6
  - @pagopa/io-wallet-utils@0.7.6

## 0.7.5

### Patch Changes

- 4accd7d: Update credential response handling to support array format for credentials
  - @pagopa/io-wallet-oauth2@0.7.5
  - @pagopa/io-wallet-oid4vp@0.7.5
  - @pagopa/io-wallet-utils@0.7.5

## 0.7.4

### Patch Changes

- 1a692a8: fix redirect_uri schema to be optional
- Updated dependencies [8c40305]
- Updated dependencies [f448bc5]
- Updated dependencies [1a692a8]
  - @pagopa/io-wallet-oid4vp@0.7.4
  - @pagopa/io-wallet-oauth2@0.7.4
  - @pagopa/io-wallet-utils@0.7.4

## 0.7.3

### Patch Changes

- Updated dependencies [a979b82]
  - @pagopa/io-wallet-oid4vp@0.7.3
  - @pagopa/io-wallet-oauth2@0.7.3
  - @pagopa/io-wallet-utils@0.7.3

## 0.7.2

### Patch Changes

- 8d383be: Improve error messaging and enhance module exports
- Updated dependencies [8d383be]
- Updated dependencies [1f00123]
  - @pagopa/io-wallet-oid4vp@0.7.2
  - @pagopa/io-wallet-oauth2@0.7.2
  - @pagopa/io-wallet-utils@0.7.2

## 0.7.1

### Patch Changes

- Updated dependencies [5d2e6df]
  - @pagopa/io-wallet-oid4vp@0.7.1
  - @pagopa/io-wallet-oauth2@0.7.1
  - @pagopa/io-wallet-utils@0.7.1

## 0.7.0

### Patch Changes

- Updated dependencies [f6d86e5]
- Updated dependencies [b84d8c2]
  - @pagopa/io-wallet-oid4vp@0.7.0
  - @pagopa/io-wallet-oauth2@0.7.0
  - @pagopa/io-wallet-utils@0.7.0

## 0.6.2

### Patch Changes

- Updated dependencies [e0af6dc]
  - @pagopa/io-wallet-oauth2@0.6.2
  - @pagopa/io-wallet-oid4vp@0.6.2
  - @pagopa/io-wallet-utils@0.6.2

## 0.6.1

### Patch Changes

- Updated dependencies [b2fc74d]
- Updated dependencies [aaae8bb]
  - @pagopa/io-wallet-oauth2@0.6.1
  - @pagopa/io-wallet-oid4vp@0.6.1
  - @pagopa/io-wallet-utils@0.6.1

## 0.6.0

### Minor Changes

- b2a7475: Add credential request implementation

### Patch Changes

- Updated dependencies [b2a7475]
  - @pagopa/io-wallet-oauth2@0.6.0
  - @pagopa/io-wallet-utils@0.6.0
  - @pagopa/io-wallet-oid4vp@0.6.0

## 0.5.1

### Patch Changes

- @pagopa/io-wallet-utils@0.5.1

## 0.5.0

### Patch Changes

- @pagopa/io-wallet-utils@0.5.0

## 0.4.2

### Patch Changes

- 936caa4: Fix TypeScript type resolution by correcting package.json exports

## 0.4.1

### Patch Changes

- 7356f00: Fix publish public to npm

## 0.4.0
