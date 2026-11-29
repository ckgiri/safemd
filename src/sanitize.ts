import { removeInvisible } from "./invisible";
import type { Finding, Options, Result } from "./types";
import { decodeEntities, hostAllowed, hostOf, looksLikeExfiltration, normalizeUrl, sameSite, schemeOf, shownHost } from "./url";

// Every quantifier is bounded so no input can make a pattern backtrack for long.
const TEXT = String.raw`(?:[^\[\]\\\n]|\\.|\[(?:[^\[\]\\\n]|\\.){0,500}\]){0,1000}`;
const DEST = String.raw`(<[^<>\n]{0,2000}>|(?:[^\s()\\]|\\.|\((?:[^\s()\\]|\\.){0,500}\)){0,2000})`;
const TITLE = String.raw`(\s{1,10}(?:"[^"\n]{0,500}"|'[^'\n]{0,500}'|\([^()\n]{0,500}\)))?`;
const LABEL = String.raw`((?:[^\[\]\\\n]|\\.){0,999})`;

const IMG_INLINE = new RegExp(String.raw`!\[(${TEXT})\]\(\s{0,10}${DEST}${TITLE}\s{0,10}\)`, "g");
const IMG_REF = new RegExp(String.raw`!\[(${TEXT})\]\[${LABEL}\]`, "g");
const IMG_SHORT = new RegExp(String.raw`!\[(${TEXT})\](?![\[(:])`, "g");
const LINK_INLINE = new RegExp(String.raw`(?<![!\\])\[(${TEXT})\]\(\s{0,10}${DEST}${TITLE}\s{0,10}\)`, "g");
const LINK_REF = new RegExp(String.raw`(?<![!\\\]])\[(${TEXT})\]\[${LABEL}\]`, "g");
const LINK_SHORT = new RegExp(String.raw`(?<![!\\\]])\[(${TEXT})\](?![\[(:])`, "g");
const AUTOLINK = /<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^<>\s]{0,2000})>/g;
const BARE_URL = /(?<![\w/(<\[`@])(https?:\/\/[^\s<>()[\]`]{1,2000}|www\.[^\s<>()[\]`]{1,2000})/g;
const DEFINITION = /^ {0,3}\[((?:[^\]\\\n]|\\.){1,999})\]:[ \t]*(<[^<>\n]{0,2000}>|\S{1,2000})/gm;

const DANGEROUS_OPEN = /<(script|style|iframe|object|embed|template|noscript|svg|math|form|textarea|select|frameset|frame|applet)\b[^>]{0,2000}>/gi;
const TAG = /<\/?[A-Za-z][A-Za-z0-9-]{0,40}(?:\s(?:[^<>"']|"[^"]{0,2000}"|'[^']{0,2000}'){0,2000})?\/?>/g;
const FENCE = /^ {0,3}(`{3,}|~{3,})/;

const NUL = String.fromCharCode(0);
const REPLACEMENT_CHAR = String.fromCharCode(0xfffd);

interface Config {
  allowImages: string[];
  allowLinks: string[];
  protocols: string[];
  relativeUrls: boolean;
  dataImages: boolean;
  html: "strip" | "escape" | "keep";
  deceptiveLinks: "reveal" | "remove" | "keep";
  suspiciousLinks: "keep" | "remove";
  stripInvisible: boolean;
  imagePlaceholder: (alt: string, url: string) => string;
}

const escapeBrackets = (s: string) => s.replace(/(?<!\\)[[\]]/g, "\\$&");
const short = (s: string) => (s.length > 200 ? `${s.slice(0, 197)}...` : s);

function config(options: Options = {}): Config {
  return {
    allowImages: options.allowImages ?? [],
    allowLinks: options.allowLinks ?? ["*"],
    protocols: (options.protocols ?? ["https", "http", "mailto"]).map((p) => p.toLowerCase().replace(/:$/, "")),
    relativeUrls: options.relativeUrls ?? true,
    dataImages: options.dataImages ?? false,
    html: options.html ?? "strip",
    deceptiveLinks: options.deceptiveLinks ?? "reveal",
    suspiciousLinks: options.suspiciousLinks ?? "keep",
    stripInvisible: options.stripInvisible ?? true,
    imagePlaceholder: options.imagePlaceholder ?? ((alt) => (alt.trim() ? `\\[image: ${escapeBrackets(alt.trim())}\\]` : "\\[image\\]")),
  };
}

/** Inline code wrapping, with a backtick fence longer than any run inside. */
function asCode(text: string): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((r) => r.length));
  const fence = "`".repeat(longest + 1);
  return `${fence}${longest ? " " : ""}${text}${longest ? " " : ""}${fence}`;
}

type ImageDecision = { keep: true } | { keep: false; finding: Finding };

function decideImage(raw: string, alt: string, c: Config): ImageDecision {
  const url = normalizeUrl(raw);
  const scheme = schemeOf(url);
  if (!scheme && !url.startsWith("//")) {
    return c.relativeUrls
      ? { keep: true }
      : { keep: false, finding: { type: "image-blocked", severity: "medium", message: "Relative image blocked.", url, text: short(alt) } };
  }
  if (scheme === "data") {
    if (c.dataImages && /^data:image\/(?:png|gif|jpe?g|webp|avif)[;,]/i.test(url)) return { keep: true };
    return { keep: false, finding: { type: "image-blocked", severity: "medium", message: "data: image blocked.", url: short(url), text: short(alt) } };
  }
  if (!scheme || scheme === "http" || scheme === "https") {
    const host = hostOf(url);
    if (host && hostAllowed(host, c.allowImages)) return { keep: true };
    return {
      keep: false,
      finding: {
        type: "image-blocked",
        severity: "high",
        message: `Image from ${host ?? "an unknown host"} blocked: loading it would send a request, and anything in its URL, to that host.`,
        url: short(url),
        host,
        text: short(alt),
      },
    };
  }
  return { keep: false, finding: { type: "unsafe-url", severity: "high", message: `Image with a ${scheme}: URL removed.`, url: short(url), text: short(alt) } };
}

type LinkDecision = { action: "keep" } | { action: "text" } | { action: "reveal"; host: string };

function decideLink(raw: string, text: string, c: Config, findings: Finding[]): LinkDecision {
  const url = normalizeUrl(raw);
  const scheme = schemeOf(url);
  if (!scheme && !url.startsWith("//")) {
    if (c.relativeUrls) return { action: "keep" };
    findings.push({ type: "link-blocked", severity: "medium", message: "Relative link removed.", url, text: short(text) });
    return { action: "text" };
  }
  if (scheme && !c.protocols.includes(scheme)) {
    findings.push({ type: "unsafe-url", severity: "high", message: `Link with a ${scheme}: URL removed.`, url: short(url), text: short(text) });
    return { action: "text" };
  }
  const host = hostOf(url);
  if (host && !hostAllowed(host, c.allowLinks)) {
    findings.push({ type: "link-blocked", severity: "medium", message: `Link to ${host} removed: the host isn't allowed.`, url: short(url), host, text: short(text) });
    return { action: "text" };
  }
  if (host && looksLikeExfiltration(url)) {
    findings.push({
      type: "suspicious-link",
      severity: "medium",
      message: `Link to ${host} carries a long encoded payload in its URL, a way to smuggle data out.`,
      url: short(url),
      host,
      text: short(text),
    });
    if (c.suspiciousLinks === "remove") return { action: "text" };
  }
  const shown = shownHost(text);
  if (host && shown && !sameSite(shown, host)) {
    findings.push({ type: "deceptive-link", severity: "medium", message: `Link text shows ${shown} but the link goes to ${host}.`, url: short(url), host, text: short(text) });
    if (c.deceptiveLinks === "remove") return { action: "text" };
    if (c.deceptiveLinks === "reveal") return { action: "reveal", host };
  }
  return { action: "keep" };
}

const normalizeLabel = (label: string) => label.trim().replace(/\s+/g, " ").toLowerCase();

/** Removes `<!-- … -->` comments. Searches forward only, so thousands of unclosed `<!--` stay fast. */
function removeComments(s: string, findings: Finding[]): string {
  let out = "";
  let last = 0;
  for (let start = s.indexOf("<!--"); start >= 0; start = s.indexOf("<!--", last)) {
    const close = s.indexOf("-->", start + 4);
    if (close < 0) break; // no closing marker anywhere after this, so none after later ones either
    findings.push({
      type: "html-comment",
      severity: "medium",
      message: "HTML comment removed: comments are hidden from the reader but not from software.",
      text: short(s.slice(start, close + 3)),
    });
    out += s.slice(last, start);
    last = close + 3;
  }
  return out + s.slice(last);
}

/** Removes `<script>…</script>` and similar elements with their content. Linear: each closing tag is searched for once. */
function removeDangerous(s: string, findings: Finding[]): string {
  const lower = s.toLowerCase();
  const unclosed = new Set<string>();
  let out = "";
  let last = 0;
  DANGEROUS_OPEN.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DANGEROUS_OPEN.exec(s))) {
    const tag = m[1]!.toLowerCase();
    if (unclosed.has(tag)) continue;
    const closeAt = lower.indexOf(`</${tag}`, m.index + m[0].length);
    const end = closeAt < 0 ? -1 : lower.indexOf(">", closeAt);
    if (end < 0) {
      unclosed.add(tag); // the generic tag pass still removes the opening tag itself
      continue;
    }
    findings.push({ type: "html-dangerous", severity: "high", message: `<${tag}> element removed with its content.`, text: short(s.slice(m.index, end + 1)) });
    out += s.slice(last, m.index);
    last = end + 1;
    DANGEROUS_OPEN.lastIndex = last;
  }
  return out + s.slice(last);
}

function processText(input: string, defs: Map<string, string>, c: Config, findings: Finding[]): string {
  // Inline code renders literally: set it aside so nothing inside it is touched.
  const codeSpans: string[] = [];
  let s = input.replace(/(`+)(?!`)([\s\S]{0,5000}?[^`])\1(?!`)/g, (m) => `${NUL}${codeSpans.push(m) - 1}${NUL}`);

  if (c.html !== "keep") {
    s = removeComments(s, findings);
    s = s.replace(/<!--/g, "&lt;!--");
    s = removeDangerous(s, findings);
    let tags = 0;
    let sample = "";
    s = s.replace(TAG, (m) => {
      tags++;
      sample ||= m;
      return c.html === "escape" ? `&lt;${m.slice(1)}` : "";
    });
    if (tags) {
      findings.push({
        type: "html-removed",
        severity: /^<\/?(?:img|a|iframe|script|object|embed|link|meta|base|form|input|video|audio|source)\b/i.test(sample) ? "high" : "low",
        message: `${tags} HTML tag${tags === 1 ? "" : "s"} ${c.html === "escape" ? "escaped" : "removed"}.`,
        text: short(sample),
      });
    }
  }

  const image = (whole: string, alt: string, url: string | undefined) => {
    if (url === undefined) return whole; // a reference with no definition is plain text
    const d = decideImage(url, alt, c);
    if (d.keep) return whole;
    findings.push(d.finding);
    return c.imagePlaceholder(alt, normalizeUrl(url));
  };
  s = s.replace(IMG_INLINE, (whole, alt: string, url: string) => image(whole, alt, url));
  s = s.replace(IMG_REF, (whole, alt: string, label: string) => image(whole, alt, defs.get(normalizeLabel(label || alt))));
  s = s.replace(IMG_SHORT, (whole, alt: string) => image(whole, alt, defs.get(normalizeLabel(alt))));

  const textOnly = (text: string) => (/https?:\/\/|www\./i.test(text) ? asCode(text) : text);
  const link = (whole: string, text: string, url: string | undefined, rebuild: (newText: string) => string) => {
    if (url === undefined) return whole;
    const d = decideLink(url, text, c, findings);
    if (d.action === "keep") return whole;
    if (d.action === "text") return textOnly(text);
    return rebuild(`${text} (${d.host})`);
  };
  s = s.replace(LINK_INLINE, (whole, text: string, url: string, title: string | undefined) =>
    link(whole, text, url, (t) => `[${t}](${url}${title ?? ""})`),
  );
  s = s.replace(LINK_REF, (whole, text: string, label: string) =>
    link(whole, text, defs.get(normalizeLabel(label || text)), (t) => `[${t}][${label || text}]`),
  );
  s = s.replace(LINK_SHORT, (whole, text: string) => link(whole, text, defs.get(normalizeLabel(text)), (t) => `[${t}][${text}]`));
  s = s.replace(AUTOLINK, (whole, url: string) => {
    const d = decideLink(url, url, c, findings);
    return d.action === "keep" ? whole : asCode(decodeEntities(url));
  });
  // Bare web addresses become links in GitHub-flavored Markdown; check them when hosts are restricted or payloads removed.
  if (!c.allowLinks.includes("*") || c.suspiciousLinks === "remove") {
    s = s.replace(BARE_URL, (whole) => {
      const d = decideLink(whole.startsWith("www.") ? `https://${whole}` : whole, whole, c, findings);
      return d.action === "keep" ? whole : asCode(whole);
    });
  }

  return s.replace(new RegExp(`${NUL}(\\d+)${NUL}`, "g"), (_, i: string) => codeSpans[Number(i)]!);
}

/** Splits Markdown into fenced code blocks (left untouched) and everything else. */
function segments(markdown: string): Array<{ code: boolean; text: string }> {
  const out: Array<{ code: boolean; text: string }> = [];
  const lines = markdown.split("\n");
  let buffer: string[] = [];
  let fence: string | undefined;
  const flush = (code: boolean) => {
    if (buffer.length) out.push({ code, text: buffer.join("\n") });
    buffer = [];
  };
  for (const line of lines) {
    const m = FENCE.exec(line);
    if (fence === undefined && m) {
      flush(false);
      fence = m[1]!;
      buffer.push(line);
    } else if (fence !== undefined && m && m[1]![0] === fence[0] && m[1]!.length >= fence.length && line.trim() === m[1]) {
      buffer.push(line);
      flush(true);
      fence = undefined;
    } else {
      buffer.push(line);
    }
  }
  flush(fence !== undefined);
  return out;
}

// ---------------------------------------------------------------- public API

/** Makes Markdown safe to render and reports what was changed. Never throws. */
export function inspect(markdown: string, options?: Options): Result {
  if (typeof markdown !== "string" || !markdown) return { markdown: typeof markdown === "string" ? markdown : "", findings: [] };
  try {
    const c = config(options);
    const findings: Finding[] = [];
    let text = markdown.split(NUL).join(REPLACEMENT_CHAR);

    if (c.stripInvisible) {
      const r = removeInvisible(text);
      if (r.removed) {
        text = r.text;
        findings.push({
          type: "hidden-characters",
          severity: r.tags ? "high" : "medium",
          message: r.tags
            ? `${r.removed} invisible characters removed, including ${r.tags} tag characters that can hide instructions from the reader.`
            : `${r.removed} invisible character${r.removed === 1 ? "" : "s"} removed.`,
        });
      }
    }

    const parts = segments(text);
    const defs = new Map<string, string>();
    for (const part of parts) {
      if (part.code) continue;
      for (const m of part.text.matchAll(DEFINITION)) {
        const label = normalizeLabel(m[1]!);
        if (!defs.has(label)) defs.set(label, m[2]!);
      }
    }
    const out = parts.map((p) => (p.code ? p.text : processText(p.text, defs, c, findings))).join("\n");
    return { markdown: out, findings };
  } catch {
    // Something unexpected: fail closed rather than pass unsafe Markdown through.
    return {
      markdown: "",
      findings: [{ type: "html-dangerous", severity: "high", message: "The Markdown couldn't be processed, so it was removed." }],
    };
  }
}

/** Returns Markdown that's safe to render: blocked images, unsafe links, raw HTML and hidden characters are handled. */
export function sanitize(markdown: string, options?: Options): string {
  return inspect(markdown, options).markdown;
}

/** Lists what `sanitize` would change, without changing anything. */
export function scan(markdown: string, options?: Options): Finding[] {
  return inspect(markdown, options).findings;
}

/** True when `sanitize` would leave the Markdown unchanged. */
export function isSafe(markdown: string, options?: Options): boolean {
  return scan(markdown, options).length === 0;
}

/** Checks one URL. Returns it when it's safe as an image (`kind: "image"`) or link (`kind: "link"`), otherwise `undefined`. */
export function safeUrl(url: string, kind: "image" | "link", options?: Options): string | undefined {
  if (typeof url !== "string") return undefined;
  const c = config(options);
  if (kind === "image") return decideImage(url, "", c).keep ? url : undefined;
  const d = decideLink(url, "", c, []);
  return d.action === "text" ? undefined : url;
}

/**
 * A `urlTransform` for react-markdown and similar renderers: images and links that aren't safe get an empty URL.
 * `<ReactMarkdown urlTransform={createUrlTransform()}>`
 */
export function createUrlTransform(options?: Options): (url: string, key: string) => string {
  return (url, key) => safeUrl(url, key === "src" ? "image" : "link", options) ?? "";
}
