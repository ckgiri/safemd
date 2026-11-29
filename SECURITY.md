# Security policy

safemd exists to stop unsafe Markdown from being rendered, so a way around it is a vulnerability. Thank you for reporting it responsibly.

## Supported versions

Security fixes go into the latest release. Please upgrade to the newest version before reporting.

## Report a vulnerability privately

Please **don't open a public issue** for a vulnerability. Report it through [GitHub's private vulnerability reporting](https://github.com/ckgiri/safemd/security/advisories/new), or email **ckgdev@gmail.com**.

Include the safemd version, the options you used, the input Markdown, the output, and the renderer it was rendered with (for example react-markdown 9 or marked 15). You'll get an acknowledgement, a fix as soon as possible, and credit in the release notes if you'd like.

## What counts as a vulnerability

| Report privately | Open a normal issue |
|---|---|
| Output that still loads an image from a host not in `allowImages` | Safe Markdown that gets changed (a false alarm) |
| Output with a `javascript:`, `data:` or other blocked URL that a renderer turns into a working link or image | A renderer or framework you'd like a recipe for |
| Output that runs script, or keeps an `<iframe>`, `<script>` or event-handler attribute | A new option or check you'd like |
| An input that makes `sanitize` run for a long time | Docs or examples that could be clearer |
| Hidden instructions (comments, invisible characters) that survive sanitizing | |
