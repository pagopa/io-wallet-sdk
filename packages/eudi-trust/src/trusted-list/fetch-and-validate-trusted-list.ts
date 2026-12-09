import {
  CallbackContext,
  createFetcher,
  hasStatusOrThrow,
} from "@pagopa/io-wallet-utils";

import { TrustedListError, TrustedListErrorCode } from "../errors";
import { includesCertificate } from "../x509/certificate";
import { GetX509CertificateMetadataCallback } from "../x509/types";
import { VerifySignatureCallback } from "../xades/types";
import { verifyXAdESSignature } from "../xades/verify-xades-signature";
import { TRUSTED_LIST_MEDIA_TYPE, TrustedListProfile } from "./constants";
import { parseTrustedList } from "./parse-trusted-list";
import { TrustedList } from "./z-trusted-list";

export interface FetchTrustedListOptions {
  callbacks: Pick<CallbackContext, "fetch">;
  /** The URL to download the Trusted List from. */
  trustedListUrl: string;
}

export interface ValidateTrustedListOptions {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
    verifySignature: VerifySignatureCallback;
  } & Pick<CallbackContext, "hash">;
  /** Validation time. Defaults to the current time. */
  now?: Date;
  /** The expected Trusted List profile, which selects the schema the Trusted List must follow. */
  profile: TrustedListProfile;
  /**
   * DER certificates encoded in base64 that may sign the Trusted List: the
   * OJEU certificates for the LOTL, the certificates of the LOTL pointer for a
   * Member State Trusted List.
   */
  trustedCertificates: string[];
  /** The signed Trusted List XML document. */
  xml: string;
}

export interface ParsedTrustedList {
  document: TrustedList;
  /** The DER signer certificate, encoded in base64. */
  signerCertificate: string;
  xml: string;
}

// ETSI SPEC-DEVIATION
// ETSI TS 119 612 clause 6.2.1.1 requires the application/vnd.etsi.tsl+xml
// media type, but EU Trusted Lists are commonly served as generic XML.
const ALLOWED_TRUSTED_LIST_CONTENT_TYPES = [
  TRUSTED_LIST_MEDIA_TYPE,
  "application/xml",
  "text/xml",
];

const ERROR_CODES: Record<
  TrustedListProfile,
  Record<"expired" | "signature" | "untrustedSigner", TrustedListErrorCode>
> = {
  [TrustedListProfile.EUListOfTrustedLists]: {
    expired: "LOTL_NEXTUPDATE_PASSED",
    signature: "LOTL_SIGNATURE_VERIFICATION_FAILED",
    untrustedSigner: "PIVOT_n_LOTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJEU",
  },
  [TrustedListProfile.EUMemberStateTrustedList]: {
    expired: "EUTL_NEXTUPDATE_PASSED",
    signature: "EUTL_SIGNATURE_VERIFICATION_FAILED",
    untrustedSigner: "EUTLSO_SIGNER_CERT_NOT_AUTHENTICATED_BY_LOTL",
  },
};

/**
 * Downloads a signed Trusted List without validating it: use
 * {@link validateTrustedList} before trusting its content.
 *
 * @returns The Trusted List XML document.
 * @throws {TrustedListError} if the response is not an XML document.
 */
export async function fetchTrustedList(
  options: FetchTrustedListOptions,
): Promise<string> {
  const fetch = createFetcher(options.callbacks.fetch);

  const response = await fetch(options.trustedListUrl, {
    headers: { Accept: ALLOWED_TRUSTED_LIST_CONTENT_TYPES.join(", ") },
  });
  await hasStatusOrThrow(200)(response);

  const contentType = response.headers.get("Content-Type");
  if (
    !ALLOWED_TRUSTED_LIST_CONTENT_TYPES.some((allowedContentType) =>
      contentType?.includes(allowedContentType),
    )
  ) {
    throw new TrustedListError(
      `Unsupported content type ${contentType}: expected one of ${ALLOWED_TRUSTED_LIST_CONTENT_TYPES.join(", ")}`,
      { code: "TRUSTED_LIST_FETCH_FAILED" },
    );
  }

  return response.text();
}

/**
 * Authenticates a Trusted List (ETSI TS 119 612) as per ETSI TS 119 615
 * clauses 4.1 and 4.2: the list must be current, its XAdES signature valid and
 * its signer one of `trustedCertificates`. Pivots are not supported.
 *
 * A validated Trusted List can be reused until its `NextUpdate`.
 *
 * @returns The parsed Trusted List and its signer certificate.
 * @throws {ValidationError} if the Trusted List is malformed.
 * @throws {XAdESError} if the signature is invalid.
 * @throws {TrustedListError} if the Trusted List cannot be trusted, or is
 * expired or closed.
 *
 * @see https://italia.github.io/eid-wallet-it-docs/releases/1.5.0/en/trust-evaluation.html#trusted-list-validation
 * @see https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf
 */
export async function validateTrustedList(
  options: ValidateTrustedListOptions,
): Promise<ParsedTrustedList> {
  const { callbacks, profile, trustedCertificates, xml } = options;
  const now = options.now ?? new Date();
  const errorCodes = ERROR_CODES[profile];

  const { document, trustedList } = parseTrustedList({ profile, xml });
  const { ListIssueDateTime, NextUpdate } = trustedList.SchemeInformation;

  if (now < new Date(ListIssueDateTime)) {
    throw new TrustedListError("Trusted List is not yet valid", {
      code: "TRUSTED_LIST_NOT_YET_VALID",
    });
  }
  if (NextUpdate === null) {
    throw new TrustedListError("Trusted List is closed", {
      code: errorCodes.expired,
    });
  }
  if (now >= new Date(NextUpdate)) {
    throw new TrustedListError("Trusted List has expired", {
      code: errorCodes.expired,
    });
  }

  const { signerCertificate } = await verifyXAdESSignature({
    callbacks,
    document,
    errorMessagePrefix: "Trusted List signature verification failed:",
    now,
  });

  const { notAfter, notBefore } =
    await callbacks.getX509CertificateMetadata(signerCertificate);
  if ((notBefore && now < notBefore) || (notAfter && now > notAfter)) {
    throw new TrustedListError(
      "Trusted List signer certificate is not valid at this time",
      { code: errorCodes.signature },
    );
  }

  if (!includesCertificate(trustedCertificates, signerCertificate)) {
    throw new TrustedListError(
      "Trusted List signer certificate is not trusted",
      {
        code: errorCodes.untrustedSigner,
      },
    );
  }

  return { document: trustedList, signerCertificate, xml };
}
