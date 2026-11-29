# Changelog

## 1.1.0

No changes to how the library behaves; upgrading is safe.

- README: a before-and-after screenshot of an attack-filled AI reply and safemd's output.
- The project is open to contributors: contributing guide, code of conduct, security policy (bypasses are reported privately) and issue templates.

## 1.0.0

First release: make AI-generated Markdown safe to render.

- `sanitize(markdown)`, `inspect(markdown)`, `scan(markdown)`, `isSafe(markdown)`, `safeUrl(url, kind)` and `createUrlTransform()` for react-markdown.
- Blocks images from hosts not on an allowlist, the leak that needs no click (inline, reference-style, protocol-relative and `data:` images).
- Removes `javascript:`, `vbscript:`, `data:`, `file:` and other unsafe URLs, including entity-encoded and hidden-character tricks.
- Reveals deceptive links whose text names a different site; reports links carrying encoded payloads.
- Removes `<script>`, `<iframe>` and similar elements with their content, strips or escapes other HTML, and removes HTML comments.
- Removes invisible Unicode (tag characters, bidi controls, zero-width), keeping emoji and Indic joiners.
- Leaves code blocks and inline code untouched. Linear time, zero dependencies, never throws.
