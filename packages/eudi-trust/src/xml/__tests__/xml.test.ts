import { ValidationError } from "@pagopa/io-wallet-utils";
import { describe, expect, it } from "vitest";

import { parseXmlDocument } from "../parse-xml-document";
import { xmlElementToObject } from "../xml-element-to-object";

const toObject = (xml: string) => {
  const root = parseXmlDocument(xml).documentElement;
  if (!root) throw new Error("No root element");
  return xmlElementToObject(root);
};

describe("parseXmlDocument", () => {
  it("applies the XML 1.0 line-end and attribute-value normalisation", () => {
    const root = parseXmlDocument(
      '<r a="x\ty\r\nz">a\r\nb\rc d</r>',
    ).documentElement;

    expect(root?.getAttribute("a")).toBe("x y z");
    expect(root?.textContent).toBe("a\nb\nc d");
  });

  it("decodes character and predefined entity references", () => {
    const root = parseXmlDocument(
      '<r a="&#xD;&#9;&quot;">&#65;&#x42;&amp;&lt;<![CDATA[<c>]]></r>',
    ).documentElement;

    expect(root?.getAttribute("a")).toBe('\r\t"');
    expect(root?.textContent).toBe("AB&<<c>");
  });

  it("resolves namespaces", () => {
    const root = parseXmlDocument(
      '<p:r xmlns:p="urn:p" xmlns:q="urn:q" q:a="1"/>',
    ).documentElement;

    expect(root?.namespaceURI).toBe("urn:p");
    expect(root?.getAttributeNS("urn:q", "a")).toBe("1");
  });

  it.each([
    ["mismatched tags", "<r><e></r>"],
    ["a duplicate attribute", '<r a="1" a="2"/>'],
    ["an undefined entity", "<r>&e;</r>"],
    ["an unbound namespace prefix", "<p:r/>"],
    ["content after the root element", "<r/><r/>"],
    ["an empty document", ""],
  ])("rejects %s", (_, xml) => {
    expect(() => parseXmlDocument(xml)).toThrow(ValidationError);
    expect(() => parseXmlDocument(xml)).toThrow("not well-formed");
  });

  it("rejects a document type declaration", () => {
    expect(() =>
      parseXmlDocument('<!DOCTYPE r [<!ENTITY e "e">]><r/>'),
    ).toThrow("must not contain a document type declaration");
  });
});

describe("xmlElementToObject", () => {
  it("keys children and attributes by local name", () => {
    expect(
      toObject(
        '<p:r xmlns:p="urn:p" xmlns:q="urn:q" xml:lang="en" q:a="1"><q:e>x</q:e><!--c--><?pi?></p:r>',
      ),
    ).toEqual({ a: "1", e: "x", lang: "en" });
  });

  it("turns repeated children into arrays", () => {
    expect(toObject("<r><e>1</e><f/><e>2</e><e>3</e></r>")).toEqual({
      e: ["1", "2", "3"],
      f: "",
    });
  });

  it("trims text and keeps it under value when there are attributes", () => {
    expect(
      toObject('<r><e a="1">\n  x  \n</e><f a="2"/><g>\n  y\n</g></r>'),
    ).toEqual({ e: { a: "1", value: "x" }, f: { a: "2" }, g: "y" });
  });

  it("ignores text between child elements", () => {
    expect(toObject("<r>\n  x<e>1</e>\n</r>")).toEqual({ e: "1" });
  });
});
