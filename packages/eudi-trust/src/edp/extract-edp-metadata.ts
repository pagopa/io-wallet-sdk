import type { aptitudeCredentialIssuerMetadata } from "@pagopa/io-wallet-oid-federation";
import type { z } from "zod";

import { EDPError } from "../errors";

/**
 * Returns the full EDP for the issued configuration, from the validated
 * credential_configurations_supported map.
 * An existing configuration without an EDP returns undefined.
 */
export function extractEDPMetadata(
  configurations: z.output<
    typeof aptitudeCredentialIssuerMetadata
  >["credential_configurations_supported"],
  credentialConfigurationId: string,
) {
  const configuration = configurations[credentialConfigurationId];

  if (!configuration) {
    throw new EDPError(
      `Credential configuration '${credentialConfigurationId}' was not found in the issuer metadata.`,
      { code: "CREDENTIAL_CONFIGURATION_NOT_FOUND" },
    );
  }

  return configuration?.credential_metadata?.embedded_disclosure_policy;
}
