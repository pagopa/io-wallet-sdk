type RDNAttributes = Record<string, string>;

function parseRdns(value: string): RDNAttributes[] | undefined {
  const attribute =
    /(?<type>[a-z][a-z0-9-]*|[0-9]+(?:\.[0-9]+)+)=(?<value>(?:\\(?:[0-9a-f]{2}|[ "#+,;<>=\\])|[^\\,+"<>;])*)(?<separator>[,+]|$)/iy;
  const rdns: RDNAttributes[] = [];
  let rdn: RDNAttributes = {};

  if (!value || value.includes("\0")) {
    return undefined;
  }

  while (attribute.lastIndex < value.length) {
    const groups = attribute.exec(value)?.groups;
    const type = groups?.type?.toLowerCase();
    const raw = groups?.value;

    if (
      !type ||
      raw === undefined ||
      /^[ #]/.test(raw) ||
      /(?<!\\)(?:\\\\)* $/.test(raw) ||
      Object.hasOwn(rdn, type)
    ) {
      return undefined;
    }

    try {
      rdn[type] = raw.replace(/(?:\\[0-9a-f]{2})+|\\./gi, (escaped) =>
        escaped.length === 2
          ? escaped.slice(1)
          : decodeURIComponent(escaped.replace(/\\/g, "%")),
      );
    } catch {
      return undefined;
    }

    if (groups?.separator !== "+") {
      rdns.push(rdn);
      rdn = {};
    }

    if (groups?.separator && attribute.lastIndex === value.length) {
      return undefined;
    }
  }

  return rdns;
}

/**
 * Compares parsed DN attributes exactly. RDN order is significant, while
 * attribute order within each RDN is not.
 */
export function matchDistinguishedName(
  actual: string,
  expected: string,
): boolean {
  const actualRdns = parseRdns(actual);
  const expectedRdns = parseRdns(expected);

  if (
    !actualRdns ||
    !expectedRdns ||
    actualRdns.length !== expectedRdns.length
  ) {
    return false;
  }

  return actualRdns.every((rdn, index) => {
    const expectedRdn = expectedRdns[index];
    const attributes = Object.entries(rdn);
    return (
      expectedRdn !== undefined &&
      attributes.length === Object.keys(expectedRdn).length &&
      attributes.every(
        ([key, value]) =>
          Object.hasOwn(expectedRdn, key) && expectedRdn[key] === value,
      )
    );
  });
}
