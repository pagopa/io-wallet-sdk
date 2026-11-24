import {
  CallbackContext,
  decodeBase64,
  decodeUtf8String,
  formatError,
} from "@pagopa/io-wallet-utils";
import { Document, Element, Node } from "@xmldom/xmldom";

import { XAdESError, XAdESErrorCode } from "../errors";
import { canonicalize } from "../xml";
import {
  DIGEST_ALGORITHMS,
  ENVELOPED_SIGNATURE_TRANSFORM,
  EXCLUSIVE_CANONICALIZATION,
  SIGNATURE_ALGORITHMS,
  SIGNED_PROPERTIES_TYPE,
  XADES_NAMESPACE,
  XMLDSIG_NAMESPACE,
} from "./constants";
import { VerifySignatureCallback } from "./types";

export interface VerifyXAdESSignatureOptions {
  callbacks: {
    verifySignature: VerifySignatureCallback;
  } & Pick<CallbackContext, "hash">;
  /** The signed document, parsed with `parseXmlDocument`. */
  document: Document;
  /** An optional prefix to include in the error messages thrown by this function. */
  errorMessagePrefix?: string;
  /** Validation time of the claimed signing time. Defaults to the current time. */
  now?: Date;
}

export interface VerifiedXAdESSignature {
  /** The DER signer certificate taken from `ds:KeyInfo`, encoded in base64. */
  signerCertificate: string;
  /** The claimed signing time, from `xades:SigningTime`. */
  signingTime: Date;
}

const ROOT_TRANSFORMS = `${ENVELOPED_SIGNATURE_TRANSFORM} ${EXCLUSIVE_CANONICALIZATION}`;

const children = (parent: Element, namespace: string, localName: string) =>
  Array.from(parent.childNodes).filter(
    (node): node is Element =>
      node.nodeType === Node.ELEMENT_NODE &&
      (node as Element).namespaceURI === namespace &&
      (node as Element).localName === localName,
  );

const isDescendantOf = (node: Node, ancestor: Node) => {
  for (let current = node.parentNode; current; current = current.parentNode) {
    if (current === ancestor) return true;
  }
  return false;
};

const base64Text = (element: Element) =>
  (element.textContent ?? "").replace(/\s/g, "");

const bytesEqual = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

/** Elements by `Id`, to resolve same-document references and detect duplicates. */
const indexIds = (document: Document) => {
  const ids = new Map<string, Element[]>();
  for (const element of Array.from(document.getElementsByTagName("*"))) {
    const id = element.getAttribute("Id");
    if (id !== null) ids.set(id, [...(ids.get(id) ?? []), element]);
  }
  return ids;
};

type Reader = ReturnType<typeof createReader>;

function createReader(options: VerifyXAdESSignatureOptions) {
  const fail = (
    message: string,
    code: XAdESErrorCode = "XADES_INVALID_SIGNATURE",
    cause?: unknown,
  ) =>
    new XAdESError(formatError(message, options.errorMessagePrefix), {
      cause,
      code,
    });

  const child = (parent: Element, namespace: string, localName: string) => {
    const [element, ...others] = children(parent, namespace, localName);
    if (!element || others.length > 0) {
      throw fail(
        `${parent.tagName} must contain exactly one ${localName} element`,
      );
    }
    return element;
  };

  const algorithm = <T>(table: Record<string, T>, method: Element) => {
    const uri = method.getAttribute("Algorithm") ?? "";
    const value = Object.prototype.hasOwnProperty.call(table, uri)
      ? table[uri]
      : undefined;
    if (!value) {
      throw fail(`Unsupported algorithm ${uri}`, "XADES_UNSUPPORTED_ALGORITHM");
    }
    return value;
  };

  /** Checks `data` against the `ds:DigestMethod` and `ds:DigestValue` children of `parent`. */
  const digestMatches = async (data: Uint8Array, parent: Element) =>
    bytesEqual(
      await options.callbacks.hash(
        data,
        algorithm(
          DIGEST_ALGORITHMS,
          child(parent, XMLDSIG_NAMESPACE, "DigestMethod"),
        ),
      ),
      decodeBase64(base64Text(child(parent, XMLDSIG_NAMESPACE, "DigestValue"))),
    );

  return { algorithm, child, digestMatches, fail };
}

/**
 * Checks the references of `ds:SignedInfo` (ETSI TS 119 612 clause B.1.0) and
 * their digests, returning the referenced `xades:SignedProperties`.
 */
async function checkReferences(
  reader: Reader,
  document: Document,
  signature: Element,
  signedInfo: Element,
) {
  const root = document.documentElement;
  const ids = indexIds(document);
  /** The only element identified by a same-document URI. */
  const resolve = (uri: null | string) => {
    if (uri === "") return root ?? undefined;
    const targets = uri?.startsWith("#") ? ids.get(uri.slice(1)) : undefined;
    return targets?.length === 1 ? targets[0] : undefined;
  };
  let rootReferences = 0;
  let signedProperties: Element | undefined;

  for (const reference of children(
    signedInfo,
    XMLDSIG_NAMESPACE,
    "Reference",
  )) {
    const uri = reference.getAttribute("URI");
    const target = resolve(uri);
    const isRoot = target === root;
    if (!target || (!isRoot && !isDescendantOf(target, signature))) {
      throw reader.fail(
        `ds:Reference URI "${uri}" must identify the root element or exactly one element of the signature`,
        "XADES_INVALID_REFERENCE",
      );
    }

    const transforms = Array.from(
      reference.getElementsByTagNameNS(XMLDSIG_NAMESPACE, "Transform"),
      (transform) => transform.getAttribute("Algorithm"),
    ).join(" ");
    const expected = isRoot ? ROOT_TRANSFORMS : EXCLUSIVE_CANONICALIZATION;
    if (transforms !== expected) {
      throw reader.fail(
        `ds:Reference URI "${uri}" must have the transforms ${expected}`,
        "XADES_INVALID_REFERENCE",
      );
    }

    if (isRoot) rootReferences++;
    if (reference.getAttribute("Type") === SIGNED_PROPERTIES_TYPE) {
      if (
        signedProperties ||
        target.namespaceURI !== XADES_NAMESPACE ||
        target.localName !== "SignedProperties"
      ) {
        throw reader.fail(
          "ds:SignedInfo must contain exactly one ds:Reference to xades:SignedProperties",
          "XADES_INVALID_REFERENCE",
        );
      }
      signedProperties = target;
    }

    const canonical = canonicalize(target, {
      exclude: isRoot ? signature : undefined,
    });
    if (!(await reader.digestMatches(decodeUtf8String(canonical), reference))) {
      throw reader.fail(
        `The digest of ds:Reference URI "${uri}" does not match`,
        "XADES_REFERENCE_DIGEST_MISMATCH",
      );
    }
  }

  if (rootReferences !== 1 || !signedProperties) {
    throw reader.fail(
      "ds:SignedInfo must contain exactly one ds:Reference to the root element and one to xades:SignedProperties",
      "XADES_INVALID_REFERENCE",
    );
  }

  return signedProperties;
}

/** Checks `xades:SigningTime` and `xades:SigningCertificateV2`, returning the signing time. */
async function checkSignedProperties(
  reader: Reader,
  signedProperties: Element,
  signerCertificate: string,
  now: Date,
) {
  const properties = reader.child(
    signedProperties,
    XADES_NAMESPACE,
    "SignedSignatureProperties",
  );

  const signingTime = new Date(
    reader.child(properties, XADES_NAMESPACE, "SigningTime").textContent ?? "",
  );
  if (Number.isNaN(signingTime.getTime())) {
    throw reader.fail("xades:SigningTime is not a valid date and time");
  }
  if (signingTime.getTime() > now.getTime()) {
    throw reader.fail(
      "xades:SigningTime is later than the validation time",
      "XADES_SIGNING_TIME_IN_FUTURE",
    );
  }

  // ETSI TS 119 612 clause B.1.1: SigningCertificateV2 secures the scheme
  // operator identifier, and its first entry is the signer certificate.
  const [signerReference] = children(
    reader.child(properties, XADES_NAMESPACE, "SigningCertificateV2"),
    XADES_NAMESPACE,
    "Cert",
  );
  if (
    !signerReference ||
    !(await reader.digestMatches(
      decodeBase64(signerCertificate),
      reader.child(signerReference, XADES_NAMESPACE, "CertDigest"),
    ))
  ) {
    throw reader.fail(
      "xades:SigningCertificateV2 does not identify the signer certificate",
      "XADES_SIGNING_CERTIFICATE_MISMATCH",
    );
  }

  return signingTime;
}

/**
 * Verifies the enveloped XAdES Baseline B signature (ETSI EN 319 132-1) of a
 * Trusted List under the constraints of ETSI TS 119 612 clause 5.7.1 and
 * Annex B:
 * - exactly one `ds:Signature`, child of the root element;
 * - exclusive canonicalization of `ds:SignedInfo`;
 * - exactly one reference to the root element, with the enveloped-signature
 *   and exclusive canonicalization transforms, and exactly one reference to
 *   `xades:SignedProperties`. Any other reference must identify an element of
 *   the signature and have only the exclusive canonicalization transform;
 * - exactly one certificate in `ds:KeyInfo`, which the first entry of
 *   `xades:SigningCertificateV2` identifies;
 * - a `xades:SigningTime` not later than `now`.
 *
 * Digests are computed with the `hash` callback and the signature value is
 * verified with the `verifySignature` callback. The signer certificate is
 * neither validated nor checked against trusted certificates.
 *
 * @throws {XAdESError} when the signature is invalid.
 */
export async function verifyXAdESSignature(
  options: VerifyXAdESSignatureOptions,
): Promise<VerifiedXAdESSignature> {
  const { document } = options;
  const reader = createReader(options);

  const signatures = document.getElementsByTagNameNS(
    XMLDSIG_NAMESPACE,
    "Signature",
  );
  const signature = signatures[0];
  if (
    !signature ||
    signatures.length > 1 ||
    signature.parentNode !== document.documentElement
  ) {
    throw reader.fail(
      "The document must contain exactly one ds:Signature element, as a child of the root element",
    );
  }

  const signedInfo = reader.child(signature, XMLDSIG_NAMESPACE, "SignedInfo");
  if (
    reader
      .child(signedInfo, XMLDSIG_NAMESPACE, "CanonicalizationMethod")
      .getAttribute("Algorithm") !== EXCLUSIVE_CANONICALIZATION
  ) {
    throw reader.fail(
      `ds:CanonicalizationMethod must be ${EXCLUSIVE_CANONICALIZATION}`,
      "XADES_UNSUPPORTED_CANONICALIZATION",
    );
  }
  const algorithm = reader.algorithm(
    SIGNATURE_ALGORITHMS,
    reader.child(signedInfo, XMLDSIG_NAMESPACE, "SignatureMethod"),
  );

  // ETSI TS 119 612 clause 5.7.1: ds:KeyInfo holds only the signer certificate.
  const certificates = reader
    .child(signature, XMLDSIG_NAMESPACE, "KeyInfo")
    .getElementsByTagNameNS(XMLDSIG_NAMESPACE, "X509Certificate");
  const certificate = certificates[0];
  if (!certificate || certificates.length > 1) {
    throw reader.fail(
      "ds:KeyInfo must contain exactly one certificate",
      "XADES_INVALID_KEY_INFO",
    );
  }
  const signerCertificate = base64Text(certificate);

  const signedProperties = await checkReferences(
    reader,
    document,
    signature,
    signedInfo,
  );
  const signingTime = await checkSignedProperties(
    reader,
    signedProperties,
    signerCertificate,
    options.now ?? new Date(),
  );

  let verified: boolean;
  try {
    verified = await options.callbacks.verifySignature({
      algorithm,
      certificate: signerCertificate,
      data: decodeUtf8String(canonicalize(signedInfo)),
      signature: decodeBase64(
        base64Text(
          reader.child(signature, XMLDSIG_NAMESPACE, "SignatureValue"),
        ),
      ),
    });
  } catch (error) {
    throw reader.fail(
      `Failed to verify the signature value: ${error instanceof Error ? error.message : String(error)}`,
      "XADES_SIGNATURE_VERIFICATION_FAILED",
      error,
    );
  }
  if (!verified) {
    throw reader.fail(
      "The signature value is not valid",
      "XADES_SIGNATURE_VERIFICATION_FAILED",
    );
  }

  return { signerCertificate, signingTime };
}
