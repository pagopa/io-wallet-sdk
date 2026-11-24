import { describe, expect, it } from "vitest";
import { ExclusiveCanonicalization } from "xml-crypto";

import { swedishTrustedListXml } from "../../__tests__/trusted-list-fixtures";
import { canonicalize } from "../canonicalize";
import { parseXmlDocument } from "../parse-xml-document";

/** An independent implementation of Exclusive XML Canonicalization 1.0. */
const referenceCanonicalize = (node: unknown) =>
  new ExclusiveCanonicalization().process(node as never, {});

const elementsOf = (xml: string) =>
  Array.from(parseXmlDocument(xml).getElementsByTagName("*"));

describe("canonicalize", () => {
  it.each([
    [
      "unused namespace declarations",
      '<a xmlns="urn:a" xmlns:b="urn:b" xmlns:unused="urn:u"><b:c/></a>',
    ],
    [
      "attributes sorted by namespace and local name",
      '<a xmlns:z="urn:a" xmlns:y="urn:b" y:k="2" z:k="1" k="0" b="3"/>',
    ],
    [
      "an undeclared default namespace",
      '<a xmlns="urn:a"><b xmlns=""><c/></b><d/></a>',
    ],
    [
      "a prefix bound again to another namespace",
      '<p:a xmlns:p="urn:1"><p:b xmlns:p="urn:2"><p:c/></p:b><p:d/></p:a>',
    ],
    [
      "namespaces of an ancestor outside the subset",
      '<r xmlns="urn:r" xmlns:p="urn:p"><p:b p:x="1"><c/></p:b></r>',
    ],
    [
      "escaped characters",
      '<a b="&quot;&amp;&lt;&#9;&#10;&#13;&gt;\'">&amp;&lt;&gt;&#13;"\'</a>',
    ],
    ["CDATA sections and comments", "<a><![CDATA[<x>&]]><!--c-->text</a>"],
    ["xml attributes", '<a xml:lang="en"><b xml:space="preserve"/></a>'],
    ["whitespace and empty elements", "<a>\n  <b/>\n  <c></c>\n</a>"],
    ["non-ASCII text", '<a b="café \u{1F600}">è 中 \u{1F600}</a>'],
  ])("renders %s as the reference implementation", (_, xml) => {
    for (const element of elementsOf(xml)) {
      expect(canonicalize(element)).toBe(referenceCanonicalize(element));
    }
  });

  it("renders a Trusted List as the reference implementation", () => {
    const root = parseXmlDocument(swedishTrustedListXml).documentElement;

    expect(root && canonicalize(root)).toBe(referenceCanonicalize(root));
  });

  it("renders the expected output", () => {
    const [, child] = elementsOf(
      '<r xmlns="urn:r" xmlns:p="urn:p"><p:b z="1" a="2"><c/></p:b></r>',
    );

    expect(child && canonicalize(child)).toBe(
      '<p:b xmlns:p="urn:p" a="2" z="1"><c xmlns="urn:r"></c></p:b>',
    );
  });

  it("excludes a node and its descendants", () => {
    const [root, excluded] = elementsOf("<a>1<b><c/></b>2</a>");

    expect(root && canonicalize(root, { exclude: excluded })).toBe("<a>12</a>");
  });
});
