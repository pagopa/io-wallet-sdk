import { HashAlgorithm } from "@pagopa/io-wallet-utils";

import type { XmlSignatureAlgorithm } from "./types";

export const XMLDSIG_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#";

export const XADES_NAMESPACE = "http://uri.etsi.org/01903/v1.3.2#";

/** `Type` of the `ds:Reference` to the XAdES signed properties (ETSI EN 319 132-1 clause 4.3.1). */
export const SIGNED_PROPERTIES_TYPE =
  "http://uri.etsi.org/01903#SignedProperties";

export const EXCLUSIVE_CANONICALIZATION =
  "http://www.w3.org/2001/10/xml-exc-c14n#";

export const ENVELOPED_SIGNATURE_TRANSFORM =
  "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/** SHA-2 digest algorithms (RFC 6931 clause 2.1). */
export const DIGEST_ALGORITHMS: Record<string, HashAlgorithm> = {
  "http://www.w3.org/2001/04/xmldsig-more#sha384": HashAlgorithm.Sha384,
  "http://www.w3.org/2001/04/xmlenc#sha256": HashAlgorithm.Sha256,
  "http://www.w3.org/2001/04/xmlenc#sha512": HashAlgorithm.Sha512,
};

/** RSA and ECDSA signature algorithms with SHA-2 (RFC 6931 clauses 2.3 and 2.3.10). */
export const SIGNATURE_ALGORITHMS: Record<string, XmlSignatureAlgorithm> = {
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": {
    hash: HashAlgorithm.Sha256,
    name: "ECDSA",
  },
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": {
    hash: HashAlgorithm.Sha384,
    name: "ECDSA",
  },
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": {
    hash: HashAlgorithm.Sha512,
    name: "ECDSA",
  },
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": {
    hash: HashAlgorithm.Sha256,
    name: "RSASSA-PKCS1-v1_5",
  },
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": {
    hash: HashAlgorithm.Sha384,
    name: "RSASSA-PKCS1-v1_5",
  },
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": {
    hash: HashAlgorithm.Sha512,
    name: "RSASSA-PKCS1-v1_5",
  },
  "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": {
    hash: HashAlgorithm.Sha256,
    name: "RSA-PSS",
  },
  "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": {
    hash: HashAlgorithm.Sha384,
    name: "RSA-PSS",
  },
  "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": {
    hash: HashAlgorithm.Sha512,
    name: "RSA-PSS",
  },
};
