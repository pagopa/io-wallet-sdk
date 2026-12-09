---
"@pagopa/io-wallet-oauth2": patch
---

fix: auto-generated PAR `state` is hex-encoded (alphanumeric) for all spec versions, as required by the specs; `V1_5` Wallet Attestation lifetime must be strictly less than 24 hours
