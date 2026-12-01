import {
  type CallbackContext,
  HashAlgorithm,
  decodeBase64,
  decodeJwt,
  encodeToBase64Url,
  encodeToUtf8String,
  hasStatusOrThrow,
  parseWithErrorHandling,
  verifyJwt,
  zCompactJwt,
} from "@pagopa/io-wallet-utils";
import { z } from "zod";

import type { GetX509CertificateMetadataCallback } from "../x509/types";

import { LoTEError } from "../errors";
import { zJAdESHeader } from "../jades/z-jades";
import { includesCertificate, normalizeCertificate } from "../x509/certificate";
import { MAX_LOTE_PIVOTS } from "./constants";
import {
  type AptitudeLoTE,
  type AptitudeLoTEPointer,
  AptitudeLoTEProfile,
  zAptitudeLoTEForProfile,
  zDerCertificate,
} from "./z-aptitude-lote";

export interface AptitudeOJARecord {
  /** Location of the current LoTE for this profile, as published in the OJA. */
  distributionUrl: string;
  profile: AptitudeLoTEProfile;
  /** Location identifying the OJA publication in SchemeInformationURI. */
  publicationUrl: string;
  /** DER certificates encoded in base64, authorized by this OJA publication. */
  signingCertificates: readonly string[];
}

export interface AptitudeXAdESVerification {
  /** LoTE document mapped from the verified XML element into the common ETSI LoTE field model. */
  document: unknown;
  /** Base64 DER certificate actually used to verify the enveloped XML signature. */
  signerCertificate: string;
}

/**
 * Verify the original XML using the ETSI LoTE XML schema and the APTITUDE XAdES Baseline B profile.
 * Verify the enveloped document reference, exclusive canonicalization, signed properties reference,
 * SigningTime, DataObjectFormat and SHA-256 SigningCertificateV2 binding to the KeyInfo certificate.
 * Use only local schema and document references and return data from the authenticated root element.
 * Throw on any failure, including if the signer is outside the supplied certificate set.
 */
export type VerifyAptitudeXAdESCallback = (options: {
  authorizedCertificates: readonly string[];
  xml: Uint8Array;
}) => AptitudeXAdESVerification | Promise<AptitudeXAdESVerification>;

export type AptitudeLoTESource =
  | { format: "json"; jwt: string }
  | { format: "xml"; xml: Uint8Array };

interface AptitudeLoTEValidationOptions {
  callbacks: {
    getX509CertificateMetadata: GetX509CertificateMetadataCallback;
    /** Required if the distribution point or a pivot serves XML. */
    verifyXAdES?: VerifyAptitudeXAdESCallback;
  } & Pick<CallbackContext, "hash" | "verifyJwt">;
  now?: Date;
  /** An authenticated OJA record supplied by the caller through a trusted channel. */
  ojaRecord: AptitudeOJARecord;
  profile: AptitudeLoTEProfile;
}

export interface ValidateAptitudeLoTEOptions extends AptitudeLoTEValidationOptions {
  /** Previously downloaded pivot and mirror artifacts keyed by their signed URLs. */
  linkedArtifacts?: ReadonlyMap<string, AptitudeLoTESource>;
  source: AptitudeLoTESource;
}

export interface FetchAndValidateAptitudeLoTEOptions extends AptitudeLoTEValidationOptions {
  callbacks: AptitudeLoTEValidationOptions["callbacks"] &
    Required<Pick<CallbackContext, "fetch">>;
}

export interface ValidatedAptitudeLoTE {
  readonly document: AptitudeLoTE;
  readonly format: AptitudeLoTESource["format"];
  readonly profile: AptitudeLoTEProfile;
  readonly signerCertificate: string;
}

const authenticatedRecords = new WeakMap<
  ValidatedAptitudeLoTE,
  AptitudeOJARecord
>();

const zHttpsUrl = z.url({ protocol: /^https$/ }).refine((value) => {
  const url = new URL(value);
  return !url.username && !url.password && !url.hash;
});

const zOJARecord = z.object({
  distributionUrl: zHttpsUrl,
  profile: z.enum(AptitudeLoTEProfile),
  publicationUrl: zHttpsUrl,
  signingCertificates: z.array(zDerCertificate).min(1),
});

const zAptitudeHeader = zJAdESHeader
  .omit({ typ: true, x5c: true, "x5t#o": true })
  .extend({
    crit: z.never().optional(),
    typ: z.string().optional(),
    "x5t#S256": z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  });

function readOJARecord(
  profile: AptitudeLoTEProfile,
  record: AptitudeOJARecord,
): AptitudeOJARecord {
  const result = zOJARecord.safeParse(record);
  if (!result.success || result.data.profile !== profile) {
    throw new LoTEError(
      "Invalid OJA record for the requested APTITUDE LoTE profile",
      {
        cause: result.error,
        code: "INVALID_BOOTSTRAP",
      },
    );
  }
  return result.data;
}

function assertCurrent(lote: AptitudeLoTE, now: Date): void {
  const { ListIssueDateTime, NextUpdate } = lote.ListAndSchemeInformation;
  if (!Number.isFinite(now.getTime())) {
    throw new LoTEError("Invalid APTITUDE LoTE validation time", {
      code: "INVALID_LoTE",
    });
  }
  if (now < new Date(ListIssueDateTime)) {
    throw new LoTEError("APTITUDE LoTE is not yet valid", {
      code: "LoTE_NOT_YET_VALID",
    });
  }
  if (now >= new Date(NextUpdate)) {
    throw new LoTEError("APTITUDE LoTE has expired", { code: "LoTE_EXPIRED" });
  }
}

export function assertCurrentAptitudeLoTE(
  lote: ValidatedAptitudeLoTE,
  ojaRecord: AptitudeOJARecord,
  now: Date,
): void {
  const latest = readOJARecord(lote.profile, ojaRecord);
  const original = authenticatedRecords.get(lote);
  if (
    !original ||
    original.distributionUrl !== latest.distributionUrl ||
    original.publicationUrl !== latest.publicationUrl ||
    !sameCertificateSet(
      original.signingCertificates,
      latest.signingCertificates,
    )
  ) {
    throw new LoTEError(
      "Authenticate the APTITUDE LoTE against the current OJA record",
      { code: "OJA_RECORD_CHANGED" },
    );
  }
  assertCurrent(lote.document, now);
}

function sameCertificateSet(
  first: readonly string[],
  second: readonly string[],
): boolean {
  const left = new Set(first.map(normalizeCertificate));
  const right = new Set(second.map(normalizeCertificate));
  return (
    left.size === right.size &&
    [...left].every((certificate) => right.has(certificate))
  );
}

async function verifyJSONLoTE(
  jwt: string,
  certificates: readonly string[],
  callbacks: AptitudeLoTEValidationOptions["callbacks"],
  now: Date,
  current: boolean,
): Promise<{ document: unknown; signerCertificate: string }> {
  const { compact, header, payload } = decodeJwt({
    headerSchema: zAptitudeHeader,
    jwt: parseWithErrorHandling(zCompactJwt, jwt.trim()),
  });
  const uniqueCertificates = new Map(
    certificates.map((value) => [normalizeCertificate(value), value]),
  );
  const matches: string[] = [];
  for (const certificate of uniqueCertificates.values()) {
    const digest = await callbacks.hash(
      decodeBase64(certificate.replace(/\s/g, "")),
      HashAlgorithm.Sha256,
    );
    if (encodeToBase64Url(digest) === header["x5t#S256"])
      matches.push(certificate);
  }
  const [signerCertificate] = matches;
  if (!signerCertificate || matches.length !== 1) {
    throw new LoTEError(
      "APTITUDE LoTE thumbprint does not identify an authorized signer",
      {
        code: "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJA",
      },
    );
  }
  await verifyJwt({
    compact,
    header,
    now,
    payload,
    signer: { alg: header.alg, method: "x5c", x5c: [signerCertificate] },
    skipTimeBasedValidation: !current,
    verifyJwtCallback: callbacks.verifyJwt,
  });
  return { document: payload.LoTE, signerCertificate };
}

async function verifyXMLLoTE(
  xml: Uint8Array,
  certificates: readonly string[],
  { callbacks, profile }: AptitudeLoTEValidationOptions,
): Promise<AptitudeXAdESVerification> {
  if (
    profile !== AptitudeLoTEProfile.EUQEAAProvidersList ||
    !callbacks.verifyXAdES
  ) {
    throw new LoTEError(
      "XML LoTE validation requires the QEAA profile and a XAdES verifier",
      { code: "UNSUPPORTED_LoTE_FORMAT" },
    );
  }
  return callbacks.verifyXAdES({
    authorizedCertificates: [...certificates],
    xml: new Uint8Array(xml),
  });
}

async function verifyArtifact(
  source: AptitudeLoTESource,
  certificates: readonly string[],
  options: AptitudeLoTEValidationOptions,
  now: Date,
  current: boolean,
): Promise<ValidatedAptitudeLoTE> {
  const { callbacks, profile } = options;
  let result: AptitudeXAdESVerification;
  try {
    result =
      source.format === "json"
        ? await verifyJSONLoTE(
            source.jwt,
            certificates,
            callbacks,
            now,
            current,
          )
        : await verifyXMLLoTE(source.xml, certificates, options);
  } catch (cause) {
    if (cause instanceof LoTEError) throw cause;
    throw new LoTEError("APTITUDE LoTE signature verification failed", {
      cause,
      code: "LoTE_SIGNATURE_VERIFICATION_FAILED",
    });
  }
  const { signerCertificate } = result;
  if (
    !zDerCertificate.safeParse(signerCertificate).success ||
    !includesCertificate([...certificates], signerCertificate)
  ) {
    throw new LoTEError(
      "APTITUDE LoTE signer is outside the authorized certificate set",
      { code: "PIVOT_n_SIGNER_CERT_NOT_AUTHENTICATED_BY_OJA" },
    );
  }
  const document = parseWithErrorHandling(
    zAptitudeLoTEForProfile(profile),
    result.document,
    "Invalid APTITUDE LoTE document",
  );
  const info = document.ListAndSchemeInformation;
  const metadata =
    await callbacks.getX509CertificateMetadata(signerCertificate);
  const checkTime = current ? now : new Date(info.ListIssueDateTime);
  if (
    metadata.country !== info.SchemeTerritory ||
    !info.SchemeOperatorName.some(({ value }) =>
      metadata.organizations.includes(value),
    ) ||
    !metadata.notBefore ||
    !metadata.notAfter ||
    !(metadata.notBefore <= checkTime && checkTime <= metadata.notAfter)
  ) {
    throw new LoTEError(
      "APTITUDE LoTE signer does not match the scheme operator or is outside its certificate validity period",
      { code: "LoTE_SIGNATURE_VERIFICATION_FAILED" },
    );
  }
  return { document, format: source.format, profile, signerCertificate };
}

async function verifyPublishedAnchorIdentities(
  document: AptitudeLoTE,
  getMetadata: GetX509CertificateMetadataCallback,
): Promise<void> {
  const metadataByCertificate = new Map<
    string,
    Awaited<ReturnType<GetX509CertificateMetadataCallback>>
  >();
  for (const entity of document.TrustedEntitiesList ?? []) {
    const { TEName, TETradeName } = entity.TrustedEntityInformation;
    const registrationIds =
      TETradeName?.map(({ value }) => value).filter(
        (value) => !/^OJ:/i.test(value),
      ) ?? [];
    const certificates = new Set(
      entity.TrustedEntityServices.flatMap(({ ServiceInformation }) =>
        ServiceInformation.ServiceDigitalIdentity.X509Certificates.map(
          ({ val }) => val,
        ),
      ),
    );
    for (const certificate of certificates) {
      const key = normalizeCertificate(certificate);
      const metadata =
        metadataByCertificate.get(key) ?? (await getMetadata(certificate));
      metadataByCertificate.set(key, metadata);
      if (
        !TEName.some(({ value }) => metadata.organizations.includes(value)) ||
        (registrationIds.length &&
          !registrationIds.some(
            (value) => value === metadata.subject?.organizationIdentifier,
          ))
      ) {
        throw new LoTEError(
          "APTITUDE trust anchor certificate does not match the trusted entity's name or registration identifier",
          { code: "INVALID_LoTE" },
        );
      }
    }
  }
}

function getSelfPointer(
  lote: ValidatedAptitudeLoTE,
  preferredUrl?: string,
): AptitudeLoTEPointer | undefined {
  if (lote.profile === AptitudeLoTEProfile.EUPubEAAProvidersList) return;

  const info = lote.document.ListAndSchemeInformation;
  const mimeTypes =
    lote.format === "json"
      ? ["application/jwt", "application/jose", "application/json"]
      : ["application/xml", "text/xml"];
  const pointers =
    info.PointersToOtherLoTE?.filter(({ LoTEQualifiers }) =>
      LoTEQualifiers.some(
        (qualifier) =>
          qualifier.LoTEType === info.LoTEType &&
          qualifier.SchemeTerritory === info.SchemeTerritory &&
          mimeTypes.includes(qualifier.MimeType),
      ),
    ) ?? [];
  const preferred = pointers.filter(
    ({ LoTELocation }) => LoTELocation === preferredUrl,
  );
  const candidates = preferred.length ? preferred : pointers;
  const [pointer] = candidates;
  if (
    !pointer ||
    candidates.length !== 1 ||
    !zHttpsUrl.safeParse(pointer.LoTELocation).success
  ) {
    throw new LoTEError("Expected one applicable APTITUDE LoTE self-pointer", {
      code: "INVALID_LoTE_POINTER",
    });
  }
  return pointer;
}

function pointerCertificates(
  pointer: AptitudeLoTEPointer | undefined,
): string[] {
  return (
    pointer?.ServiceDigitalIdentities?.flatMap(
      ({ X509Certificates }) => X509Certificates?.map(({ val }) => val) ?? [],
    ) ?? []
  );
}

function pivotURLs(
  lote: AptitudeLoTE,
  record: AptitudeOJARecord,
  mirrorUrl?: string,
): string[] {
  const urls = lote.ListAndSchemeInformation.SchemeInformationURI.map(
    ({ uriValue }) => uriValue,
  );
  const publicationIndex = urls.indexOf(record.publicationUrl);
  if (publicationIndex < 0) {
    throw new LoTEError(
      "OJA publication is missing from APTITUDE scheme information",
      { code: "OJA_LOCATION_INPUT_NOT_MATCHING_OJA_LOCATION_IN_LoTE" },
    );
  }
  const pivots = urls.slice(0, publicationIndex);
  if (pivots.length > MAX_LOTE_PIVOTS) {
    throw new LoTEError("APTITUDE LoTE pivot safety limit exceeded", {
      code: "LoTE_TRAVERSAL_LIMIT",
    });
  }
  const path = new Set(
    [
      record.distributionUrl,
      record.publicationUrl,
      mirrorUrl ?? record.distributionUrl,
    ].map((url) => new URL(url).href),
  );
  for (const url of pivots) {
    if (!zHttpsUrl.safeParse(url).success || path.has(new URL(url).href)) {
      throw new LoTEError("Invalid or cyclic APTITUDE LoTE pivot URL", {
        code: "INVALID_LoTE_POINTER",
      });
    }
    path.add(new URL(url).href);
  }
  return pivots;
}

function requireSignerLink(
  pointer: AptitudeLoTEPointer | undefined,
  signerCertificate: string,
): void {
  if (!includesCertificate(pointerCertificates(pointer), signerCertificate)) {
    throw new LoTEError(
      "APTITUDE LoTE pivot does not authorize the next signer",
      { code: "PIVOT_i-1_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i" },
    );
  }
}

function sameSource(
  first: AptitudeLoTESource,
  second: AptitudeLoTESource,
): boolean {
  if (first.format === "json" && second.format === "json")
    return first.jwt.trim() === second.jwt.trim();
  return (
    first.format === "xml" &&
    second.format === "xml" &&
    first.xml.length === second.xml.length &&
    first.xml.every((byte, index) => byte === second.xml[index])
  );
}

function freezeDocument(value: unknown): void {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.values(value).forEach(freezeDocument);
  }
}

type LoadArtifact = (url: string) => Promise<AptitudeLoTESource>;

async function validate(
  options: AptitudeLoTEValidationOptions,
  record: AptitudeOJARecord,
  source: AptitudeLoTESource,
  load: LoadArtifact,
): Promise<ValidatedAptitudeLoTE> {
  const now = new Date(options.now ?? Date.now());
  const artifact =
    source.format === "xml"
      ? { ...source, xml: new Uint8Array(source.xml) }
      : { ...source };
  const current = await verifyArtifact(
    artifact,
    record.signingCertificates,
    options,
    now,
    true,
  );
  const { ListAndSchemeInformation: info } = current.document;
  if (!info.DistributionPoints.includes(record.distributionUrl)) {
    throw new LoTEError(
      "APTITUDE LoTE does not contain the OJA distribution point",
      { code: "LoTE_FILE_CONFLICT" },
    );
  }
  assertCurrent(current.document, now);
  const pointer = getSelfPointer(current, record.distributionUrl);
  if (pointer) requireSignerLink(pointer, current.signerCertificate);
  const mirrorUrl = pointer?.LoTELocation;
  const pivots = pivotURLs(current.document, record, mirrorUrl);
  if (
    mirrorUrl &&
    mirrorUrl !== record.distributionUrl &&
    !sameSource(artifact, await load(mirrorUrl))
  ) {
    throw new LoTEError(
      "APTITUDE LoTE mirror does not match the OJA distribution point",
      { code: "LoTE_FILE_CONFLICT" },
    );
  }

  // The signed URLs are listed newest first. Authenticate the oldest pivot with the OJA
  // keys, then use each verified pointer's certificates to authenticate the next link.
  let authorized = record.signingCertificates;
  for (const url of pivots.reverse()) {
    try {
      const pivot = await verifyArtifact(
        await load(url),
        authorized,
        options,
        now,
        false,
      );
      const pivotPointer = getSelfPointer(
        pivot,
        pivot.document.ListAndSchemeInformation.DistributionPoints[0],
      );
      requireSignerLink(pivotPointer, pivot.signerCertificate);
      authorized = pointerCertificates(pivotPointer);
    } catch (cause) {
      throw new LoTEError(`APTITUDE LoTE pivot verification failed at ${url}`, {
        cause,
        code: "PIVOT_i_SIGNATURE_VERIFICATION_FAILED",
      });
    }
  }
  if (
    pivots.length &&
    !includesCertificate([...authorized], current.signerCertificate)
  ) {
    throw new LoTEError(
      "APTITUDE LoTE signer is missing from the authenticated pivot chain",
      { code: "PIVOT_i-1_SIGNER_CERT_NOT_AUTHENTICATED_BY_PIVOT_i" },
    );
  }

  await verifyPublishedAnchorIdentities(
    current.document,
    options.callbacks.getX509CertificateMetadata,
  );
  freezeDocument(current.document);
  Object.freeze(current);
  authenticatedRecords.set(current, record);
  return current;
}

/** Authenticate a downloaded current LoTE with its type-specific OJA record. */
export async function validateAptitudeLoTE(
  options: ValidateAptitudeLoTEOptions,
): Promise<ValidatedAptitudeLoTE> {
  const record = readOJARecord(options.profile, options.ojaRecord);
  return validate(options, record, options.source, async (url) => {
    const artifact = options.linkedArtifacts?.get(url);
    if (!artifact)
      throw new LoTEError(`Missing APTITUDE LoTE artifact for ${url}`, {
        code: "INVALID_LoTE_POINTER",
      });
    return artifact;
  });
}

/** Retrieve and authenticate a current LoTE from its type-specific OJA distribution point. */
export async function fetchAndValidateAptitudeLoTE(
  options: FetchAndValidateAptitudeLoTEOptions,
): Promise<ValidatedAptitudeLoTE> {
  const record = readOJARecord(options.profile, options.ojaRecord);
  const load: LoadArtifact = async (url) => {
    try {
      const response = await options.callbacks.fetch(url, {
        headers: {
          Accept:
            "application/jwt, application/jose, application/xml, text/xml",
        },
        redirect: "error",
      });
      await hasStatusOrThrow(200)(response);
      const mimeType = response.headers
        .get("content-type")
        ?.split(";", 1)[0]
        ?.trim()
        .toLowerCase();
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (mimeType === "application/xml" || mimeType === "text/xml")
        return { format: "xml", xml: bytes };
      if (
        mimeType === "application/jwt" ||
        mimeType === "application/jose" ||
        mimeType === "application/json"
      ) {
        return { format: "json", jwt: encodeToUtf8String(bytes) };
      }
      const text = encodeToUtf8String(bytes).trimStart();
      return text.startsWith("<")
        ? { format: "xml", xml: bytes }
        : { format: "json", jwt: text };
    } catch (cause) {
      throw new LoTEError(`APTITUDE LoTE fetch failed at ${url}`, {
        cause,
        code: "LoTE_FETCH_FAILED",
      });
    }
  };
  return validate(options, record, await load(record.distributionUrl), load);
}
