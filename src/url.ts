import { isInvisible } from "./invisible";

const NAMED: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", sol: "/", lpar: "(", rpar: ")", period: ".",
  tab: " ", newline: " ", nbsp: " ", num: "#", quest: "?", equals: "=", percnt: "%", commat: "@",
};

/** Decodes HTML entities, the usual trick for hiding `javascript:` (`jav&#x61;script:`). */
export function decodeEntities(value: string): string {
  return value.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,10});?/gi, (whole, body: string) => {
    if (body[0] === "#") {
      const cp = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    }
    return NAMED[body.toLowerCase()] ?? whole;
  });
}

/** Removes characters browsers ignore in URLs, plus invisible Unicode. */
function compact(value: string): string {
  let out = "";
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (cp <= 0x20 || cp === 0x7f || isInvisible(cp)) continue;
    out += ch;
  }
  return out;
}

/** The URL as a browser would see it: angle brackets removed, entities decoded, hidden characters dropped. */
export function normalizeUrl(raw: string): string {
  let url = raw.trim();
  if (url.startsWith("<") && url.endsWith(">")) url = url.slice(1, -1);
  return compact(decodeEntities(url).replace(/\\(.)/g, "$1"));
}

/** The lowercase scheme (`https`, `javascript`…), or undefined for relative URLs. */
export function schemeOf(url: string): string | undefined {
  const m = /^([a-z][a-z0-9+.-]{0,31}):/i.exec(url);
  return m ? m[1]!.toLowerCase() : undefined;
}

/** The lowercase host of an http(s) or protocol-relative URL. */
export function hostOf(url: string): string | undefined {
  const scheme = schemeOf(url);
  if (scheme && scheme !== "http" && scheme !== "https") return undefined;
  if (!scheme && !url.startsWith("//")) return undefined;
  try {
    return new URL(url.startsWith("//") ? `https:${url}` : url).hostname.toLowerCase() || undefined;
  } catch {
    return undefined;
  }
}

/** `"example.com"` matches exactly; `"*.example.com"` matches subdomains; `"*"` matches everything. */
export function hostAllowed(host: string, patterns: string[]): boolean {
  return patterns.some((p) => {
    const pattern = p.toLowerCase();
    if (pattern === "*") return true;
    if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1));
    return host === pattern;
  });
}

/** A query or fragment carrying a long encoded payload: how data is smuggled out through a URL. */
export function looksLikeExfiltration(url: string): boolean {
  const i = url.search(/[?#]/);
  if (i < 0) return false;
  const tail = url.slice(i + 1);
  return tail.length > 200 || /[A-Za-z0-9+/_%=-]{48,}/.test(tail);
}

const DOMAIN = /^(?:https?:\/\/)?(?:www\.)?((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})(?:[/?#:]\S*)?$/i;

/** If link text looks like a web address, the host it shows. */
export function shownHost(text: string): string | undefined {
  const plain = text.replace(/[`*_~]/g, "").trim();
  const m = DOMAIN.exec(plain);
  return m ? m[1]!.toLowerCase() : undefined;
}

/** Whether a link to `realHost` honestly matches the `shown` host (same site or a subdomain of it). */
export function sameSite(shown: string, realHost: string): boolean {
  const real = realHost.replace(/^www\./, "");
  const claimed = shown.replace(/^www\./, "");
  return real === claimed || real.endsWith(`.${claimed}`);
}
