import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it, vi } from "vitest";

import {
  createTrustedListXml,
  euLotlXml,
  swedishTrustedListXml,
  trustedListSnapshotTime,
} from "../../__tests__/trusted-list-fixtures";
import {
  SignXmlOptions,
  signXml,
  testSigner,
  xadesCallbacks,
} from "../../__tests__/xades-fixtures";
import { XAdESError, XAdESErrorCode } from "../../errors";
import { TrustedListProfile } from "../../trusted-list";
import { parseXmlDocument } from "../../xml";
import { verifyXAdESSignature } from "../verify-xades-signature";

const now = new Date("2026-11-01T00:00:00Z");

const unsignedXml = createTrustedListXml(
  TrustedListProfile.EUMemberStateTrustedList,
);

const verifyXml = (xml: string, callbacks = xadesCallbacks) =>
  verifyXAdESSignature({
    callbacks,
    document: parseXmlDocument(xml),
    now,
  });

const extraReference = (uri: string, transforms: string[]) =>
  `<ds:Reference URI="${uri}"><ds:Transforms>${transforms
    .map((algorithm) => `<ds:Transform Algorithm="${algorithm}"/>`)
    .join(
      "",
    )}</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>DIGEST</ds:DigestValue></ds:Reference>`;

const addReference = (reference: string) => (signature: string) =>
  signature.replace("</ds:SignedInfo>", `${reference}</ds:SignedInfo>`);

const EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

describe("verifyXAdESSignature on published Trusted Lists", () => {
  it.each([
    ["the EU List of Trusted Lists", euLotlXml, "2026-11-09T12:55:26.000Z"],
    [
      "a Member State Trusted List",
      swedishTrustedListXml,
      "2026-10-07T11:51:04.000Z",
    ],
  ])("verifies %s", async (_, xml, signingTime) => {
    const result = await verifyXAdESSignature({
      callbacks: xadesCallbacks,
      document: parseXmlDocument(xml),
      now: trustedListSnapshotTime,
    });

    expect(result.signingTime.toISOString()).toBe(signingTime);
    expect(result.signerCertificate).toMatch(/^MII[A-Za-z0-9+/=]+$/);
  });

  it("rejects a published Trusted List whose content changed", async () => {
    await expect(
      verifyXAdESSignature({
        callbacks: xadesCallbacks,
        document: parseXmlDocument(
          swedishTrustedListXml.replace(
            "<TSLSequenceNumber>63<",
            "<TSLSequenceNumber>64<",
          ),
        ),
        now: trustedListSnapshotTime,
      }),
    ).rejects.toMatchObject({ code: "XADES_REFERENCE_DIGEST_MISMATCH" });
  });
});

describe("verifyXAdESSignature", () => {
  it("verifies an enveloped signature and returns the signer", async () => {
    const callbacks = {
      hash: vi.fn(xadesCallbacks.hash),
      verifySignature: vi.fn(xadesCallbacks.verifySignature),
    };

    await expect(verifyXml(signXml(unsignedXml), callbacks)).resolves.toEqual({
      signerCertificate: testSigner.certificate,
      signingTime: new Date("2026-10-01T00:00:00Z"),
    });
    expect(callbacks.verifySignature).toHaveBeenCalledWith(
      expect.objectContaining({
        algorithm: { hash: "sha-256", name: "ECDSA" },
        certificate: testSigner.certificate,
      }),
    );
  });

  it("accepts a root reference by Id", async () => {
    await expect(
      verifyXml(signXml(unsignedXml, { rootReferenceUri: "#TL" })),
    ).resolves.toBeDefined();
  });

  it("accepts another reference to an element of the signature", async () => {
    const xml = signXml(unsignedXml, {
      editSignature: (signature) =>
        addReference(extraReference("#key-info", [EXC_C14N]))(
          signature.replace("<ds:KeyInfo>", '<ds:KeyInfo Id="key-info">'),
        ),
    });

    await expect(verifyXml(xml)).resolves.toBeDefined();
  });

  it("throws a XAdESError", async () => {
    await expect(
      verifyXml(signXml(unsignedXml, { signingTime: "2027-01-01T00:00:00Z" })),
    ).rejects.toBeInstanceOf(XAdESError);
  });

  it("rejects a signature made with another key", async () => {
    await expect(
      verifyXml(
        signXml(unsignedXml, {
          privateKey: generateKeyPairSync("ec", { namedCurve: "P-256" })
            .privateKey,
        }),
      ),
    ).rejects.toMatchObject({ code: "XADES_SIGNATURE_VERIFICATION_FAILED" });
  });

  it("wraps the errors of the verifySignature callback", async () => {
    const error = await verifyXml(signXml(unsignedXml), {
      ...xadesCallbacks,
      verifySignature: () => {
        throw new Error("unsupported key");
      },
    }).catch((e: unknown) => e);

    expect(error).toMatchObject({
      code: "XADES_SIGNATURE_VERIFICATION_FAILED",
      message: expect.stringContaining("unsupported key"),
    });
  });

  it.each<[string, (xml: string) => string]>([
    [
      "the signed content",
      (xml) => xml.replace("<TSLSequenceNumber>1<", "<TSLSequenceNumber>2<"),
    ],
    [
      "a signed attribute",
      (xml) => xml.replace('TSLTag="', 'Other="x" TSLTag="'),
    ],
    [
      "the signed properties",
      (xml) => xml.replace("2026-10-01T00:00:00Z", "2026-10-01T00:00:01Z"),
    ],
  ])("rejects a change to %s", async (_, change) => {
    await expect(verifyXml(change(signXml(unsignedXml)))).rejects.toMatchObject(
      { code: "XADES_REFERENCE_DIGEST_MISMATCH" },
    );
  });

  it("rejects a change to the signed references", async () => {
    await expect(
      verifyXml(
        signXml(unsignedXml).replace(
          'Id="root-reference"',
          'Id="root-reference-2"',
        ),
      ),
    ).rejects.toMatchObject({ code: "XADES_SIGNATURE_VERIFICATION_FAILED" });
  });

  it("rejects a signing time later than the validation time", async () => {
    await expect(
      verifyXml(signXml(unsignedXml, { signingTime: "2026-11-01T00:00:01Z" })),
    ).rejects.toMatchObject({ code: "XADES_SIGNING_TIME_IN_FUTURE" });
  });

  it("rejects a signing certificate reference to another certificate", async () => {
    await expect(
      verifyXml(
        signXml(unsignedXml, {
          certificateDigestOf: Buffer.from("other").toString("base64"),
        }),
      ),
    ).rejects.toMatchObject({ code: "XADES_SIGNING_CERTIFICATE_MISMATCH" });
  });
});

describe("verifyXAdESSignature structure checks", () => {
  it.each<[string, SignXmlOptions, XAdESErrorCode]>([
    [
      "an unsupported signature algorithm",
      {
        editSignature: (s) =>
          s.replace("xmldsig-more#ecdsa-sha256", "xmldsig#rsa-sha1"),
      },
      "XADES_UNSUPPORTED_ALGORITHM",
    ],
    [
      "an unsupported digest algorithm",
      { editSignature: (s) => s.replace("xmlenc#sha256", "xmldsig#sha1") },
      "XADES_UNSUPPORTED_ALGORITHM",
    ],
    [
      "inclusive canonicalization",
      {
        editSignature: (s) =>
          s.replace(
            `<ds:CanonicalizationMethod Algorithm="${EXC_C14N}"/>`,
            '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>',
          ),
      },
      "XADES_UNSUPPORTED_CANONICALIZATION",
    ],
    [
      "root reference transforms in another order",
      {
        editSignature: (s) =>
          s.replace(
            `<ds:Transform Algorithm="${ENVELOPED}"/><ds:Transform Algorithm="${EXC_C14N}"/>`,
            `<ds:Transform Algorithm="${EXC_C14N}"/><ds:Transform Algorithm="${ENVELOPED}"/>`,
          ),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "a root reference without the enveloped-signature transform",
      {
        editSignature: (s) =>
          s.replace(`<ds:Transform Algorithm="${ENVELOPED}"/>`, ""),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "a second reference to the root element",
      {
        editSignature: addReference(
          extraReference("#TL", [ENVELOPED, EXC_C14N]),
        ),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "an external reference",
      {
        editSignature: addReference(
          extraReference("https://example.com/tl.xml", [EXC_C14N]),
        ),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "another reference without transforms",
      {
        editSignature: (s) =>
          addReference(extraReference("#key-info", []))(
            s.replace("<ds:KeyInfo>", '<ds:KeyInfo Id="key-info">'),
          ),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "no reference to the signed properties",
      {
        editSignature: (s) =>
          s.replace(/<ds:Reference Type="[^"]+"[\s\S]*?<\/ds:Reference>/, ""),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "no signing time",
      {
        editSignature: (s) =>
          s.replace(/<xades:SigningTime>[^<]*<\/xades:SigningTime>/, ""),
      },
      "XADES_INVALID_SIGNATURE",
    ],
    [
      "an invalid signing time",
      { signingTime: "yesterday" },
      "XADES_INVALID_SIGNATURE",
    ],
    [
      "no SigningCertificateV2",
      {
        editSignature: (s) =>
          s.replace(
            /<xades:SigningCertificateV2>[\s\S]*<\/xades:SigningCertificateV2>/,
            "",
          ),
      },
      "XADES_INVALID_SIGNATURE",
    ],
    [
      "another element with the Id of the signed properties",
      {
        editSignature: (s) =>
          s.replace(
            "</ds:Signature>",
            '<ds:Object><Wrapped Id="signed-properties"/></ds:Object></ds:Signature>',
          ),
      },
      "XADES_INVALID_REFERENCE",
    ],
    [
      "two certificates in KeyInfo",
      {
        editSignature: (s) =>
          s.replace(
            "</ds:X509Data>",
            `<ds:X509Certificate>${testSigner.certificate}</ds:X509Certificate></ds:X509Data>`,
          ),
      },
      "XADES_INVALID_KEY_INFO",
    ],
  ])("rejects %s", async (_, options, code) => {
    await expect(
      verifyXml(signXml(unsignedXml, options)),
    ).rejects.toMatchObject({ code: code });
  });

  it.each<[string, (xml: string) => string, XAdESErrorCode]>([
    [
      "a second signature",
      (xml) =>
        xml.replace(
          "</SchemeInformation>",
          '</SchemeInformation><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>',
        ),
      "XADES_INVALID_SIGNATURE",
    ],
  ])("rejects %s", async (_, change, code) => {
    await expect(verifyXml(change(signXml(unsignedXml)))).rejects.toMatchObject(
      { code: code },
    );
  });

  it("rejects a reference to an element outside the signature", async () => {
    await expect(
      verifyXml(
        signXml(unsignedXml.replace("<SchemeName>", '<SchemeName Id="name">'), {
          editSignature: addReference(extraReference("#name", [EXC_C14N])),
        }),
      ),
    ).rejects.toMatchObject({ code: "XADES_INVALID_REFERENCE" });
  });

  it("rejects a signature that is not a child of the root element", async () => {
    const xml = signXml(unsignedXml);
    const signature = /<ds:Signature\b[\s\S]*<\/ds:Signature>/.exec(xml)?.[0];

    await expect(
      verifyXml(
        xml
          .replace(signature ?? "", "")
          .replace("</SchemeInformation>", `${signature}</SchemeInformation>`),
      ),
    ).rejects.toMatchObject({ code: "XADES_INVALID_SIGNATURE" });
  });

  it("rejects an unsigned document", async () => {
    await expect(
      verifyXml(
        unsignedXml.replace(/<ds:Signature\b[\s\S]*<\/ds:Signature>/, ""),
      ),
    ).rejects.toMatchObject({ code: "XADES_INVALID_SIGNATURE" });
  });
});
