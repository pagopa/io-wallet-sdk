export class EudiTrustError extends Error {
  code: string;
  constructor(message: string, options?: { code: string } & ErrorOptions) {
    super(message, options);
    this.code = options?.code ?? "GENERIC_ERROR";
    this.name = "EudiTrustError";
  }
}

export type LoTEErrorCode =
  | "INVALID_BOOTSTRAP"
  | "INVALID_LoTE"
  | "INVALID_LoTE_POINTER"
  | "LoTE_EXPIRED"
  | "LoTE_FETCH_FAILED"
  | "LoTE_FILE_CONFLICT"
  | "LoTE_NOT_YET_VALID"
  | "LoTE_SIGNATURE_VERIFICATION_FAILED"
  | "LoTE_TRAVERSAL_LIMIT"
  | "OJEU_LOCATION_INPUT_NOT_MATCHING_OJEU_LOCATION_IN_LoTE"
  | "PIVOT_i_SIGNATURE_VERIFICATION_FAILED"
  | "PIVOT_i-1_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i"
  | "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJEU"
  | "UNEXPECTED_LoTE_TYPE";

export class LoTEError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: LoTEErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "LoTEError";
  }
}

/**
 * Sub-status values of ETSI TS 119 615 clauses 4.1 (LOTL) and 4.2 (EUMS TL),
 * plus SDK-specific codes for fetching, parsing and type checks.
 */
export type TrustedListErrorCode =
  | "EUTL_NEXTUPDATE_PASSED"
  | "EUTL_SIGNATURE_VERIFICATION_FAILED"
  | "EUTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL"
  | "LOTL_FILE_CONFLICT"
  | "LOTL_NEXTUPDATE_PASSED"
  | "LOTL_SIGNATURE_VERIFICATION_FAILED"
  | "LOTL_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL"
  | "OJEU_LOCATION_INPUT_NOT_MATCHING_OJEU_LOCATION_IN_LOTL"
  | "PIVOT_i_SIGNATURE_VERIFICATION_FAILED"
  | "PIVOT_i_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i"
  | "PIVOT_i-1_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i"
  | "PIVOT_n_LOTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJEU"
  | "TRUSTED_LIST_FETCH_FAILED"
  | "TRUSTED_LIST_NOT_YET_VALID"
  | "TRUSTED_LIST_POINTER_NOT_FOUND"
  | "UNEXPECTED_TRUSTED_LIST_TYPE";

export class TrustedListError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: TrustedListErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "TrustedListError";
  }
}

export type CertificateChainErrorCode =
  | "CERTIFICATE_CHAIN_INVALID"
  | "TRUST_ANCHOR_NOT_FOUND";

export class CertificateChainError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: CertificateChainErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "CertificateChainError";
  }
}

export type JAdESErrorCode =
  | "JADES_CRIT_PARAMETER_MISSING"
  | "JADES_IAT_IN_FUTURE"
  | "JADES_SIG_X5TS_MISMATCH"
  | "JADES_SIGNATURE_VERIFICATION_FAILED"
  | "JADES_X5T_O_MISMATCH"
  | "JADES_X5T_S256_MISMATCH";

export class JAdESError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: JAdESErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "JAdESError";
  }
}

export type XAdESErrorCode =
  | "XADES_INVALID_KEY_INFO"
  | "XADES_INVALID_REFERENCE"
  | "XADES_INVALID_SIGNATURE"
  | "XADES_REFERENCE_DIGEST_MISMATCH"
  | "XADES_SIGNATURE_VERIFICATION_FAILED"
  | "XADES_SIGNING_CERTIFICATE_MISMATCH"
  | "XADES_SIGNING_TIME_IN_FUTURE"
  | "XADES_UNSUPPORTED_ALGORITHM"
  | "XADES_UNSUPPORTED_CANONICALIZATION";

export class XAdESError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: XAdESErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "XAdESError";
  }
}

export type AuthorizationErrorCode =
  | "ATTESTATION_TYPE_NOT_REGISTERED"
  | "BINDING_FAILED"
  | "WRONG_ENTITLEMENT";

export class AuthorizationError extends EudiTrustError {
  constructor(
    message: string,
    options: { code: AuthorizationErrorCode } & ErrorOptions,
  ) {
    super(message, options);
    this.name = "AuthorizationError";
  }
}
