import { describe, expect, it } from "vitest";

import { euLotlXml } from "../../__tests__/trusted-list-fixtures";
import { TrustedListProfile } from "../constants";
import { getTrustedListPointer } from "../get-trusted-list-pointer";
import { parseTrustedList } from "../parse-trusted-list";

const { trustedList: lotl } = parseTrustedList({
  profile: TrustedListProfile.EUListOfTrustedLists,
  xml: euLotlXml,
});

describe("getTrustedListPointer", () => {
  it("returns the location and certificates of a Member State Trusted List", () => {
    const pointer = getTrustedListPointer(lotl, "IT");

    expect(pointer.location).toBe("https://eidas.agid.gov.it/TL/TSL-IT.xml");
    expect(pointer.certificates).toHaveLength(6);
  });

  it("ignores pointers to non-XML Trusted Lists", () => {
    expect(getTrustedListPointer(lotl, "BG").location).toMatch(/\.xml$/);
  });

  it("returns the pointer of the LOTL to itself", () => {
    expect(getTrustedListPointer(lotl, "EU").location).toBe(
      "https://ec.europa.eu/tools/lotl/eu-lotl.xml",
    );
  });

  it("rejects a territory without a pointer", () => {
    expect(() => getTrustedListPointer(lotl, "XX")).toThrow(
      expect.objectContaining({ code: "TRUSTED_LIST_POINTER_NOT_FOUND" }),
    );
  });
});
