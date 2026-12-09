import {
  type WalletAttestationOptionsV1_0,
  type WalletAttestationOptionsV1_3,
  type WalletAttestationOptionsV1_4,
  type WalletAttestationOptionsV1_5,
  createWalletAttestationJwtV1_0,
  createWalletAttestationJwtV1_3,
  createWalletAttestationJwtV1_4,
  createWalletAttestationJwtV1_5,
} from "@pagopa/io-wallet-oauth2";
import { KeyStorageLevelV1_3 } from "@pagopa/io-wallet-oid-federation";
import {
  type CallbackContext,
  IoWalletSdkConfig,
  ItWalletSpecsVersion,
  Jwk,
  type JwtSignerX5c,
  addSecondsToDate,
  dateToSeconds,
  dispatchByVersion,
} from "@pagopa/io-wallet-utils";

import { WalletProviderError } from "../errors";
import { WalletAttestationOptions } from "./types";
import {
  KeyAttestationStatus,
  keyAttestationTypeHeader,
} from "./z-key-attestation";

function assertV1_0Options(
  options: WalletAttestationOptions,
): asserts options is WalletAttestationOptionsV1_0 {
  if (options.signer.method !== "federation") {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.0 (federation) but received options with signer method "${options.signer.method}"`,
    );
  }
}

function assertV1_3Options(
  options: WalletAttestationOptions,
): asserts options is WalletAttestationOptionsV1_3 {
  if (options.signer.method !== "x5c") {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.3 (x5c) but received options with signer method "${options.signer.method}"`,
    );
  }
}

function assertV1_4Options(
  options: WalletAttestationOptions,
): asserts options is WalletAttestationOptionsV1_4 {
  if (options.signer.method !== "x5c") {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.4 (x5c) but received options with signer method "${options.signer.method}"`,
    );
  }
  if (!options.walletLink) {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.4 but 'walletLink' is required and missing`,
    );
  }
  if (!options.walletName) {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.4 but 'walletName' is required and missing`,
    );
  }
}

function assertV1_5Options(
  options: WalletAttestationOptions,
): asserts options is WalletAttestationOptionsV1_5 {
  if (options.signer.method !== "x5c") {
    throw new WalletProviderError(
      `Version mismatch: provider is configured for v1.5 (x5c) but received options with signer method "${options.signer.method}"`,
    );
  }
  for (const key of [
    "clientStatus",
    "walletLink",
    "walletName",
    "walletSolutionId",
    "walletVersion",
  ] as const) {
    if (!(key in options) || !options[key as keyof typeof options]) {
      throw new WalletProviderError(
        `Version mismatch: provider is configured for v1.5 but '${key}' is required and missing`,
      );
    }
  }
}

/**
 * @interface KeyAttestationOptions
 * Defines the options required to create a key attestation JWT.
 * This attestation conveys information about the cryptographic keys managed by the wallet,
 * their storage characteristics, user authentication level, and revocation status.
 */
export interface KeyAttestationOptions {
  /**
   * The array of JWKs representing the attested keys.
   */
  attestedKeys: [Jwk, ...Jwk[]];

  callbacks: Pick<CallbackContext, "signJwt">;

  /**
   * Optional URL to the key storage component certification.
   */
  certification?: string;

  /**
   * The optional expiration date for the attestation JWT. If not provided, a default lifetime will be used.
   * @type {Date}
   */
  expiresAt?: Date;

  /**
   * The issuance date of the key attestation. Defaults to the current date and time if not provided.
   * @type {Date}
   */
  issuedAt?: Date;

  issuer: string;

  /**
   * The levels of security for key storage as per ISO 18045 standards.
   * @type {[KeyStorageLevelV1_3, ...KeyStorageLevelV1_3[]]}
   */
  keyStorage: [KeyStorageLevelV1_3, ...KeyStorageLevelV1_3[]];

  /**
   * The signer information containing the Key ID and the X.509 certificate chain.
   */
  signer: JwtSignerX5c;

  /**
   * The status information related to the key attestation.
   */
  status: KeyAttestationStatus;

  /**
   * An array of JWTs representing the chain of trust from the federation's trust anchor
   * @type {[string, ...string[]]}
   */
  trustChain?: [string, ...string[]];

  /**
   * The levels of user authentication as per ISO 18045 standards.
   * @type {[KeyStorageLevel, ...KeyStorageLevel[]]}
   */
  userAuthentication: [KeyStorageLevelV1_3, ...KeyStorageLevelV1_3[]];
}

/**
 * @class WalletProvider
 * An implementation of a wallet provider for the OpenID4VCI protocol, tailored for the Italian ecosystem.
 * It handles the creation of wallet attestations required during the credential issuance flow.
 */
export class WalletProvider {
  private specVersion: ItWalletSpecsVersion;

  /**
   * Creates a wallet provider bound to a specific IT-Wallet specification version.
   *
   * @param options - SDK configuration.
   * @param options.itWalletSpecsVersion - Specification version used for wallet attestation routing.
   */
  constructor(options: IoWalletSdkConfig) {
    this.specVersion = options.itWalletSpecsVersion;
  }

  /**
   * Creates a wallet unit attestation.
   *
   * The key attestation is a signed token that describes the attested keys, their storage characteristics,
   * user authentication level, and status, and can include certification and a trust chain as needed.
   *
   * @public
   * @param {KeyAttestationOptions} options - The options used to construct and sign the key attestation JWT.
   * @returns {Promise<string>} A promise that resolves to the signed key attestation JWT.
   * @throws {WalletProviderError} Thrown when the JWT cannot be created or signed.
   */
  public async createItKeyAttestationJwt(
    options: KeyAttestationOptions,
  ): Promise<string> {
    // TODO: [SIW-5583] align the key attestation to IT-Wallet specs 1.5.0 (https://pagopa.atlassian.net/browse/SIW-5583)
    const { signJwt } = options.callbacks;

    const now = new Date();
    const issuedAt = options.issuedAt ?? now;
    const expiresAt =
      options.expiresAt ?? addSecondsToDate(now, 3600 * 24 * 360);

    const header = {
      alg: options.signer.alg,
      kid: options.signer.kid,
      typ: keyAttestationTypeHeader,
      x5c: options.signer.x5c,
      ...(options.trustChain && { trust_chain: options.trustChain }),
    };

    const payload = {
      attested_keys: options.attestedKeys,
      exp: dateToSeconds(expiresAt),
      iat: dateToSeconds(issuedAt),
      iss: options.issuer,
      key_storage: options.keyStorage,
      status: options.status,
      user_authentication: options.userAuthentication,
      ...(options.certification && { certification: options.certification }),
    };

    try {
      const { jwt } = await signJwt(options.signer, {
        header,
        payload,
      });

      return jwt;
    } catch (error) {
      throw new WalletProviderError(
        `Failed to create key attestation JWT: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Creates a wallet attestation JWT according to the configured Italian Wallet specification version.
   *
   * Version Differences:
   * - v1.0: Uses only `trust_chain` in header (federation method); no `status` claim
   * - v1.3: Requires `x5c` in header, optional `trust_chain`; supports optional `nbf` and `status` claims
   * - v1.4: Requires `x5c` in header, optional `trust_chain`; `wallet_link` and `wallet_name` are
   *   **required**; no `status` claim; sets `sub` to the DPoP JWK thumbprint
   *
   * @public
   * @param {WalletAttestationOptions} options - The necessary parameters to build the attestation.
   * @returns {Promise<string>} A promise that resolves to the signed wallet attestation JWT as a string.
   * @throws {WalletProviderError} When the provided options do not match the configured IT-Wallet
   * specification version, or when v1.4 options are missing `walletLink` or `walletName`.
   * @throws {ValidationError} When the generated wallet attestation JWT fails validation.
   * @throws {ClientAttestationError} When wallet attestation JWT creation fails unexpectedly,
   * including signing errors from the configured `signJwt` callback.
   *
   * @example v1.0 - Basic wallet attestation with trust chain
   * const jwt = await provider.createItWalletAttestationJwt({
   *   callbacks: { hash: myHashCallback, signJwt: mySignJwtCallback },
   *   dpopJwkPublic: myJwk,
   *   issuer: "https://wallet-provider.example.com",
   *   signer: {
   *     alg: "ES256",
   *     kid: "provider-key-id",
   *     trustChain: ["trust-anchor-jwt", "intermediate-jwt"]
   *   }
   * });
   *
   * @example v1.3 - Wallet attestation with x5c and optional fields
   * const jwt = await provider.createItWalletAttestationJwt({
   *   callbacks: { hash: myHashCallback, signJwt: mySignJwtCallback },
   *   dpopJwkPublic: myJwk,
   *   issuer: "https://wallet-provider.example.com",
   *   signer: {
   *     alg: "ES256",
   *     kid: "provider-key-id",
   *     x5c: ["cert1-base64", "cert2-base64"],
   *     trustChain: ["trust-anchor-jwt"] // Optional in v1.3
   *   },
   *   nbf: new Date('2025-01-01'), // Optional
   *   status: { status_list: { idx: 2, uri: "https://status.example.com" } } // Optional
   * });
   *
   * @example v1.4 - Wallet attestation with required wallet_link and wallet_name
   * const jwt = await provider.createItWalletAttestationJwt({
   *   callbacks: { hash: myHashCallback, signJwt: mySignJwtCallback },
   *   dpopJwkPublic: myJwk,
   *   issuer: "https://wallet-provider.example.com",
   *   signer: {
   *     alg: "ES256",
   *     kid: "provider-key-id",
   *     method: "x5c",
   *     x5c: ["cert1-base64", "cert2-base64"],
   *     trustChain: ["trust-anchor-jwt"] // Optional
   *   },
   *   walletLink: "https://wallet.example.com", // Required
   *   walletName: "My Wallet", // Required
   *   nbf: new Date('2025-01-01') // Optional
   * });
   */

  public async createItWalletAttestationJwt(
    options: WalletAttestationOptions,
  ): Promise<string> {
    return dispatchByVersion(this.specVersion, {
      [ItWalletSpecsVersion.V1_0]: () => {
        assertV1_0Options(options);
        return createWalletAttestationJwtV1_0({
          authenticatorAssuranceLevel: options.authenticatorAssuranceLevel,
          callbacks: options.callbacks,
          dpopJwkPublic: options.dpopJwkPublic,
          expiresAt: options.expiresAt,
          issuer: options.issuer,
          signer: options.signer,
          walletLink: options.walletLink,
          walletName: options.walletName,
        });
      },
      [ItWalletSpecsVersion.V1_3]: () => {
        assertV1_3Options(options);
        return createWalletAttestationJwtV1_3({
          callbacks: options.callbacks,
          dpopJwkPublic: options.dpopJwkPublic,
          expiresAt: options.expiresAt,
          issuer: options.issuer,
          nbf: options.nbf,
          signer: options.signer,
          status: options.status,
          walletLink: options.walletLink,
          walletName: options.walletName,
        });
      },
      [ItWalletSpecsVersion.V1_4]: () => {
        assertV1_4Options(options);
        return createWalletAttestationJwtV1_4({
          callbacks: options.callbacks,
          dpopJwkPublic: options.dpopJwkPublic,
          expiresAt: options.expiresAt,
          issuer: options.issuer,
          signer: options.signer,
          walletLink: options.walletLink,
          walletName: options.walletName,
        });
      },
      [ItWalletSpecsVersion.V1_5]: () => {
        assertV1_5Options(options);
        return createWalletAttestationJwtV1_5({
          callbacks: options.callbacks,
          clientStatus: options.clientStatus,
          dpopJwkPublic: options.dpopJwkPublic,
          expiresAt: options.expiresAt,
          nbf: options.nbf,
          signer: options.signer,
          walletLink: options.walletLink,
          walletName: options.walletName,
          walletSolutionCertificationInformation:
            options.walletSolutionCertificationInformation,
          walletSolutionId: options.walletSolutionId,
          walletVersion: options.walletVersion,
        });
      },
    });
  }
}
