import { ValidationError } from "@pagopa/io-wallet-utils";
import { DOMParser, Document, MIME_TYPE, ParseError } from "@xmldom/xmldom";

/**
 * XML 1.0 line-end handling (clause 2.11). The xmldom default follows XML 1.1,
 * which also rewrites NEL, LINE SEPARATOR and PARAGRAPH SEPARATOR and would
 * therefore change the canonical form of signed content.
 */
const normalizeXml10LineEndings = (source: string) =>
  source.replace(/\r\n?/g, "\n");

/**
 * Parses an XML document, rejecting any warning or error reported by the
 * parser, e.g. mismatched tags, duplicate attributes, unbound namespace
 * prefixes or undefined entities.
 *
 * @throws {ValidationError} if the document is not well-formed XML or declares
 * a document type.
 */
export function parseXmlDocument(xml: string): Document {
  let problem: string | undefined;
  const domParser = new DOMParser({
    locator: false,
    normalizeLineEndings: normalizeXml10LineEndings,
    onError: (level, message) => {
      problem ??= `${message} (${level})`;
      throw new Error(problem);
    },
  });

  let document: Document;
  try {
    document = domParser.parseFromString(xml, MIME_TYPE.XML_APPLICATION);
  } catch (error) {
    if (error instanceof ParseError) {
      throw new ValidationError(
        `XML document is not well-formed: ${problem ?? error.message}`,
      );
    }
    throw error;
  }

  // A DTD could only define custom entities or default attributes, which
  // would change the signed content without appearing in the document.
  if (document.doctype) {
    throw new ValidationError(
      "XML document must not contain a document type declaration",
    );
  }

  return document;
}
