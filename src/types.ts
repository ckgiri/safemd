export type Severity = "high" | "medium" | "low";

export type FindingType =
  | "image-blocked" // an image from a host that isn't allowed: loading it can leak data
  | "unsafe-url" // javascript:, data:, vbscript:, file: and other dangerous schemes
  | "link-blocked" // a link to a host that isn't allowed
  | "deceptive-link" // link text shows one site, the link goes to another
  | "suspicious-link" // a link whose query string carries a long encoded payload
  | "html-removed" // raw HTML that was stripped or escaped
  | "html-dangerous" // <script>, <iframe>, <style> and similar, removed with their content
  | "html-comment" // HTML comments, which can hide instructions from the reader
  | "hidden-characters"; // invisible Unicode (tag characters, bidi controls, zero-width)

export interface Finding {
  type: FindingType;
  severity: Severity;
  message: string;
  /** The URL involved, after decoding entities and removing hidden characters. */
  url?: string;
  /** The host the URL points to, when it has one. */
  host?: string;
  /** The link or image text, or the removed HTML. Shortened to 200 characters. */
  text?: string;
}

export interface Options {
  /**
   * Hosts images may load from. Default `[]`: external images are blocked, because loading one sends a request
   * (with anything in its URL) to that host. `"*.example.com"` matches subdomains; `"*"` allows every host.
   */
  allowImages?: string[];
  /** Hosts links may point to. Default `["*"]`: any host, as long as the protocol is allowed. */
  allowLinks?: string[];
  /** URL schemes links may use. Default `["https", "http", "mailto"]`. Images only ever use https or http. */
  protocols?: string[];
  /** Allow relative URLs (`/docs`, `image.png`), which stay on your own site. Default `true`. */
  relativeUrls?: boolean;
  /** Allow `data:image/...` images. They make no request, but can be large or misleading. Default `false`. */
  dataImages?: boolean;
  /** Raw HTML: `"strip"` removes tags and keeps their text (default), `"escape"` shows them as text, `"keep"` leaves them. */
  html?: "strip" | "escape" | "keep";
  /** Links whose text shows a different site than they go to: `"reveal"` adds the real host (default), `"remove"`, or `"keep"`. */
  deceptiveLinks?: "reveal" | "remove" | "keep";
  /** Links carrying a long encoded payload in the query: `"keep"` (default, reported only) or `"remove"`. */
  suspiciousLinks?: "keep" | "remove";
  /** Remove invisible Unicode (tag characters, bidi controls, zero-width). Emoji and Indic joiners are kept. Default `true`. */
  stripInvisible?: boolean;
  /** What a blocked image becomes. Default: `[image: alt text]`. */
  imagePlaceholder?: (alt: string, url: string) => string;
}

export interface Result {
  /** The safe Markdown. */
  markdown: string;
  /** What was changed, and why. */
  findings: Finding[];
}
