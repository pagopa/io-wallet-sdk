## @pagopa/io-wallet-oid4vci

OpenID4VCI helpers for IT-Wallet credential issuance flows, including metadata
discovery, credential-offer parsing, authorization completion, credential
request parsing/verification, credential response creation, deferred credential
retrieval and issuer notification (IT-Wallet 1.4.7+), and wallet-provider
attestation utilities.

Detailed function documentation is maintained in source JSDoc and surfaced by
TypeScript declarations and IDEs.

## Installation

```bash
pnpm add @pagopa/io-wallet-oid4vci
```

The package uses callback injection for HTTP, signing, hashing, verification,
and encryption so SDK consumers can provide platform-specific implementations.

## Deferred issuance (IT-Wallet 1.4.7+)

When the Credential Endpoint responds `202 { transaction_id, interval }`, retrieve
the credential later with `fetchDeferredCredentialResponse`. It returns either
`{ credentials, notification_id? }` (ready) or a new `{ transaction_id, interval }`
(still pending). Once the credential is stored or discarded, report the outcome
with `sendNotification` (`credential_accepted`, `credential_deleted` or
`credential_failure`).

Both calls use the DPoP-bound Access Token, which MUST stay bound to the DPoP key
used during the issuance flow. If it expired, refresh it with `fetchTokenResponse`
from `@pagopa/io-wallet-oauth2` using `grant_type: "refresh_token"` and a DPoP
proof signed with the same key. Low-level body builders
(`createDeferredCredentialRequest`, `createNotificationRequest`) are also exported.
