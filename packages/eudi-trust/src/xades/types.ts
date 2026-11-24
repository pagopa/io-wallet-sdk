import type { HashAlgorithm } from "@pagopa/io-wallet-utils";

/**
 * A signature algorithm, named as in WebCrypto. RSA-PSS uses MGF1 with the
 * same hash and a salt as long as the hash output (RFC 6931 clause 2.3.10).
 */
export interface XmlSignatureAlgorithm {
  hash: HashAlgorithm;
  name: "ECDSA" | "RSA-PSS" | "RSASSA-PKCS1-v1_5";
}

export interface VerifySignatureOptions {
  algorithm: XmlSignatureAlgorithm;
  /** The DER signer certificate encoded in base64, whose public key verifies the signature. */
  certificate: string;
  /** The signed data. */
  data: Uint8Array;
  /**
   * The signature value. For ECDSA it is the concatenation of `r` and `s`
   * (XML Signature 1.1 clause 6.4.3), the format used by WebCrypto.
   */
  signature: Uint8Array;
}

/** Verifies a raw signature, returning whether it is valid. */
export type VerifySignatureCallback = (
  options: VerifySignatureOptions,
) => Promise<boolean> | boolean;
