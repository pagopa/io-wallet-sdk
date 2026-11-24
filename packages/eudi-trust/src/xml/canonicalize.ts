import { Element, NAMESPACE, Node } from "@xmldom/xmldom";

const TEXT_ESCAPES: Record<string, string> = {
  "\r": "&#xD;",
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
};

const ATTRIBUTE_ESCAPES: Record<string, string> = {
  "\t": "&#x9;",
  "\n": "&#xA;",
  "\r": "&#xD;",
  '"': "&quot;",
  "&": "&amp;",
  "<": "&lt;",
};

const escapeText = (value: string) =>
  value.replace(/[\r&<>]/g, (char) => TEXT_ESCAPES[char] ?? char);

const escapeAttribute = (value: string) =>
  value.replace(/[\t\n\r"&<]/g, (char) => ATTRIBUTE_ESCAPES[char] ?? char);

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function render(
  element: Element,
  renderedNamespaces: ReadonlyMap<string, string>,
  exclude: Node | undefined,
  output: string[],
) {
  const attributes = Array.from(element.attributes).filter(
    (attribute) => attribute.namespaceURI !== NAMESPACE.XMLNS,
  );

  // Only the namespaces visibly utilized by the element and its attributes are
  // rendered, unless an output ancestor already rendered the same value.
  const namespaces = new Map<string, string>();
  const prefixedAttributes = attributes.filter(({ prefix }) => prefix);
  for (const { namespaceURI, prefix } of [element, ...prefixedAttributes]) {
    const key = prefix ?? "";
    const value = namespaceURI ?? "";
    if (key !== "xml" && renderedNamespaces.get(key) !== value) {
      namespaces.set(key, value);
    }
  }

  output.push(`<${element.tagName}`);
  for (const [prefix, uri] of [...namespaces].sort(([a], [b]) =>
    compare(a, b),
  )) {
    output.push(
      ` ${prefix ? `xmlns:${prefix}` : "xmlns"}="${escapeAttribute(uri)}"`,
    );
  }
  for (const attribute of attributes.sort(
    (a, b) =>
      compare(a.namespaceURI ?? "", b.namespaceURI ?? "") ||
      compare(a.localName ?? "", b.localName ?? ""),
  )) {
    output.push(` ${attribute.name}="${escapeAttribute(attribute.value)}"`);
  }
  output.push(">");

  const childNamespaces = new Map([...renderedNamespaces, ...namespaces]);
  for (const child of Array.from(element.childNodes)) {
    if (child === exclude) continue;
    if (child.nodeType === Node.ELEMENT_NODE) {
      render(child as Element, childNamespaces, exclude, output);
    } else if (
      child.nodeType === Node.TEXT_NODE ||
      child.nodeType === Node.CDATA_SECTION_NODE
    ) {
      output.push(escapeText(child.nodeValue ?? ""));
    }
  }

  output.push(`</${element.tagName}>`);
}

/**
 * Canonicalizes the subtree of an element with Exclusive XML Canonicalization
 * 1.0 without comments, the only canonicalization allowed by ETSI TS 119 612
 * Annex B. `InclusiveNamespaces` prefix lists and processing instructions are
 * not supported: a signature that relies on them fails its digest check.
 *
 * @see https://www.w3.org/TR/xml-exc-c14n/
 */
export function canonicalize(
  element: Element,
  options: { exclude?: Node } = {},
): string {
  const output: string[] = [];
  render(element, new Map([["", ""]]), options.exclude, output);
  return output.join("");
}
