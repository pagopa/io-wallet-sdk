import { HashAlgorithm } from "@pagopa/io-wallet-utils";
import { Document, Element, XMLSerializer } from "@xmldom/xmldom";
import {
  KeyObject,
  X509Certificate,
  constants,
  createHash,
  generateKeyPairSync,
  sign,
  verify,
} from "node:crypto";

import {
  ENVELOPED_SIGNATURE_TRANSFORM,
  EXCLUSIVE_CANONICALIZATION,
  SIGNED_PROPERTIES_TYPE,
  VerifySignatureCallback,
  XADES_NAMESPACE,
  XMLDSIG_NAMESPACE,
} from "../xades";
import { canonicalize, parseXmlDocument } from "../xml";

const nodeHashName = (algorithm: HashAlgorithm) => algorithm.replace("-", "");

const sha256 = (data: Uint8Array | string) =>
  createHash("sha256").update(data).digest("base64");

/** The key pair of the synthetic signer, whose certificate is opaque test data. */
export const testSigner = {
  certificate: Buffer.from("trusted list signer").toString("base64"),
  ...generateKeyPairSync("ec", { namedCurve: "P-256" }),
};

/**
 * Callbacks backed by `node:crypto`. The public key of `testSigner` is used
 * for its certificate, the key of any other certificate is read from it.
 */
export const xadesCallbacks = {
  hash: (data: Uint8Array, algorithm: HashAlgorithm) =>
    createHash(nodeHashName(algorithm)).update(data).digest(),
  verifySignature: (({ algorithm, certificate, data, signature }) =>
    verify(
      nodeHashName(algorithm.hash),
      data,
      {
        dsaEncoding: "ieee-p1363",
        key:
          certificate === testSigner.certificate
            ? testSigner.publicKey
            : new X509Certificate(Buffer.from(certificate, "base64")).publicKey,
        ...(algorithm.name === "RSA-PSS" && {
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
        }),
      },
      signature,
    )) satisfies VerifySignatureCallback,
};

export interface SignXmlOptions {
  /** Base64 data hashed into `xades:SigningCertificateV2` instead of the certificate. */
  certificateDigestOf?: string;
  /** Changes the `ds:Signature` template before the digests are computed. */
  editSignature?: (signature: string) => string;
  privateKey?: KeyObject;
  /** `URI` of the reference to the root element. */
  rootReferenceUri?: string;
  signingTime?: string;
}

const DIGEST_PLACEHOLDER = "DIGEST";

const signatureTemplate = ({
  certificateDigestOf = testSigner.certificate,
  rootReferenceUri = "",
  signingTime = "2026-10-01T00:00:00Z",
}: SignXmlOptions) =>
  `<ds:Signature xmlns:ds="${XMLDSIG_NAMESPACE}" Id="signature"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${EXCLUSIVE_CANONICALIZATION}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference Id="root-reference" URI="${rootReferenceUri}"><ds:Transforms><ds:Transform Algorithm="${ENVELOPED_SIGNATURE_TRANSFORM}"/><ds:Transform Algorithm="${EXCLUSIVE_CANONICALIZATION}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${DIGEST_PLACEHOLDER}</ds:DigestValue></ds:Reference><ds:Reference Type="${SIGNED_PROPERTIES_TYPE}" URI="#signed-properties"><ds:Transforms><ds:Transform Algorithm="${EXCLUSIVE_CANONICALIZATION}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${DIGEST_PLACEHOLDER}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${testSigner.certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties xmlns:xades="${XADES_NAMESPACE}" Target="#signature"><xades:SignedProperties Id="signed-properties"><xades:SignedSignatureProperties><xades:SigningTime>${signingTime}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${sha256(Buffer.from(certificateDigestOf, "base64"))}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties></ds:Object></ds:Signature>`;

const findById = (document: Document, id: string) =>
  Array.from(document.getElementsByTagName("*")).find(
    (element) => element.getAttribute("Id") === id,
  );

const setText = (element: Element | undefined, value: string) => {
  if (!element?.firstChild) throw new Error("Missing element text");
  element.firstChild.nodeValue = value;
};

/**
 * Replaces the placeholder `ds:Signature` of `xml` with an enveloped XAdES
 * Baseline B signature made with `privateKey`, following ETSI TS 119 612
 * Annex B. Every `ds:DigestValue` set to `DIGEST` is computed, unless its
 * reference cannot be resolved.
 */
export function signXml(xml: string, options: SignXmlOptions = {}): string {
  const { editSignature = (signature) => signature } = options;
  const document = parseXmlDocument(
    xml.replace(
      /<ds:Signature\b[\s\S]*<\/ds:Signature>/,
      editSignature(signatureTemplate(options)),
    ),
  );
  const signature = document.getElementsByTagNameNS(
    XMLDSIG_NAMESPACE,
    "Signature",
  )[0];
  const signedInfo = signature?.getElementsByTagNameNS(
    XMLDSIG_NAMESPACE,
    "SignedInfo",
  )[0];
  const root = document.documentElement;
  if (!signature || !signedInfo || !root) {
    throw new Error("Missing ds:Signature");
  }

  for (const reference of Array.from(
    signedInfo.getElementsByTagNameNS(XMLDSIG_NAMESPACE, "Reference"),
  )) {
    const digestValue = reference.getElementsByTagNameNS(
      XMLDSIG_NAMESPACE,
      "DigestValue",
    )[0];
    if (digestValue?.textContent !== DIGEST_PLACEHOLDER) continue;

    const uri = reference.getAttribute("URI") ?? "";
    const target = uri.startsWith("#")
      ? findById(document, uri.slice(1))
      : uri
        ? undefined
        : root;
    if (!target) continue;

    setText(
      digestValue,
      sha256(
        canonicalize(target, target === root ? { exclude: signature } : {}),
      ),
    );
  }

  setText(
    signature.getElementsByTagNameNS(XMLDSIG_NAMESPACE, "SignatureValue")[0],
    sign("sha256", Buffer.from(canonicalize(signedInfo)), {
      dsaEncoding: "ieee-p1363",
      key: options.privateKey ?? testSigner.privateKey,
    }).toString("base64"),
  );

  return new XMLSerializer().serializeToString(document);
}
