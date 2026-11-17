import { Element, NAMESPACE, Node } from "@xmldom/xmldom";

export type XmlValue = XmlObject | XmlValue[] | string;
export interface XmlObject {
  [key: string]: XmlValue;
}

const TEXT_KEY = "value";

const isElement = (node: Node): node is Element =>
  node.nodeType === Node.ELEMENT_NODE;

const isText = (node: Node) =>
  node.nodeType === Node.TEXT_NODE || node.nodeType === Node.CDATA_SECTION_NODE;

const addEntry = (target: XmlObject, key: string, value: XmlValue) => {
  const existing = target[key];
  if (existing === undefined) {
    target[key] = value;
  } else if (Array.isArray(existing)) {
    existing.push(value);
  } else {
    target[key] = [existing, value];
  }
};

/**
 * Converts an element into a plain object for schema validation:
 * - children and attributes are keyed by local name, so the same element is
 *   found under the same key whatever prefix the publisher declares;
 * - a repeated child becomes an array;
 * - the text of an element without child elements is trimmed, and is kept
 *   under `value` when the element has attributes;
 * - namespace declarations, comments and processing instructions are dropped.
 */
export function xmlElementToObject(element: Element): XmlValue {
  const result: XmlObject = {};

  for (const attribute of Array.from(element.attributes)) {
    if (attribute.namespaceURI !== NAMESPACE.XMLNS) {
      addEntry(result, attribute.localName ?? attribute.name, attribute.value);
    }
  }

  const childNodes = Array.from(element.childNodes);
  const childElements = childNodes.filter(isElement);

  if (childElements.length === 0) {
    const text = childNodes
      .filter(isText)
      .map((node) => node.nodeValue ?? "")
      .join("")
      .trim();

    if (Object.keys(result).length === 0) {
      return text;
    }
    if (text) {
      result[TEXT_KEY] = text;
    }
    return result;
  }

  for (const child of childElements) {
    addEntry(
      result,
      child.localName ?? child.nodeName,
      xmlElementToObject(child),
    );
  }

  return result;
}
