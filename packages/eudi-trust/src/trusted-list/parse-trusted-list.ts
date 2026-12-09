import {
  ValidationError,
  parseWithErrorHandling,
} from "@pagopa/io-wallet-utils";
import { Document } from "@xmldom/xmldom";
import z from "zod";

import { parseXmlDocument, xmlElementToObject } from "../xml";
import { TSL_NAMESPACE, TrustedListProfile } from "./constants";
import { zEUListOfTrustedLists, zEUMemberStateTrustedList } from "./z-profiles";
import { TrustedList, TrustedListDocument } from "./z-trusted-list";

export interface ParseTrustedListOptions {
  /** The expected Trusted List profile, which selects the schema the Trusted List must follow. */
  profile: TrustedListProfile;
  /** The Trusted List XML document. */
  xml: string;
}

const ROOT_ELEMENT = "TrustServiceStatusList";

const profilesConfig: Record<
  TrustedListProfile,
  z.ZodType<TrustedListDocument>
> = {
  [TrustedListProfile.EUListOfTrustedLists]: zEUListOfTrustedLists,
  [TrustedListProfile.EUMemberStateTrustedList]: zEUMemberStateTrustedList,
};

/**
 * Parses a Trusted List (ETSI TS 119 612) and checks it against the schema of
 * `profile`. The signature is not verified: use `validateTrustedList` before
 * trusting its content.
 *
 * @returns The parsed Trusted List and the DOM its signature is verified on.
 * @throws {ValidationError} if the document is not well-formed XML, declares a
 * document type, has a root other than `TrustServiceStatusList` or does not
 * match the profile.
 */
export function parseTrustedList({ profile, xml }: ParseTrustedListOptions): {
  document: Document;
  trustedList: TrustedList;
} {
  const document = parseXmlDocument(xml);
  const root = document.documentElement;

  if (root?.localName !== ROOT_ELEMENT || root.namespaceURI !== TSL_NAMESPACE) {
    throw new ValidationError(
      `Trusted List root element must be ${ROOT_ELEMENT} in namespace ${TSL_NAMESPACE}`,
    );
  }

  const trustedList = parseWithErrorHandling(
    profilesConfig[profile],
    { [ROOT_ELEMENT]: xmlElementToObject(root) },
    `Trusted List does not match the ${profile} profile`,
  ).TrustServiceStatusList;

  return { document, trustedList };
}
