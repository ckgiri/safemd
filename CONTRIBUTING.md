# Contributing to safemd

Thanks for helping! safemd keeps AI chat apps from leaking data through Markdown, and every new test case, fixed edge case or clearer doc makes it safer for everyone using it.

Have a question or an idea? Start a [discussion](https://github.com/ckgiri/safemd/discussions).

## Ways to contribute

| You can… | How |
|---|---|
| Report Markdown that gets through unsafely (a bypass) | **Not in a public issue.** Report it privately: see [SECURITY.md](SECURITY.md) |
| Report safe Markdown that was changed | [Open a "Safe Markdown was changed" issue](https://github.com/ckgiri/safemd/issues/new?template=false-positive.yml) |
| Add a recipe for a renderer or framework | react-markdown, marked, markdown-it, Vue, Svelte, Streamlit… Recipes go in the README |
| Suggest an option or check | [Open a feature request](https://github.com/ckgiri/safemd/issues/new?template=feature-request.yml) |
| Improve the docs | Typos, clearer wording, better examples. Small PRs are welcome without an issue |

## Set up

You need Node.js 18 or later.

```bash
git clone https://github.com/ckgiri/safemd.git
cd safemd
npm install
npm test           # all tests
npm run typecheck  # TypeScript
npm run build      # builds dist/
```

## Project layout

| Path | What's in it |
|---|---|
| [src/sanitize.ts](src/sanitize.ts) | The pipeline: code blocks, HTML, images, links, autolinks, and the public API |
| [src/url.ts](src/url.ts) | URL decoding (entities, hidden characters), schemes, hosts, deceptive and suspicious links |
| [src/invisible.ts](src/invisible.ts) | Invisible Unicode, handled with numeric code points |
| [src/types.ts](src/types.ts) | Options and findings |
| [test/safemd.test.ts](test/safemd.test.ts) | Tests |

## Rules that keep safemd safe

1. **Fail closed.** When in doubt, block. A safe image that gets blocked is an annoyance; an unsafe one that gets through is a leak.
2. **Never touch code.** Fenced code blocks and inline code render as text; changing them breaks answers without making anything safer.
3. **Stay linear.** Give every regex quantifier an upper bound (`{0,2000}`, never an open `+` or `*` over arbitrary text), and use forward-only searches (`indexOf`) for anything with an opening and closing marker. The tests include inputs built to slow the code down; they must stay fast.
4. **Be idempotent.** `sanitize(sanitize(x))` must equal `sanitize(x)`, so apps can re-sanitize streamed text on every update.
5. **No escape sequences for invisible characters.** Write them as numeric code points (`String.fromCodePoint(0x200b)`, `cp === 0x202e`). Escapes have a way of turning into the real, invisible characters in source files.

## Tests

For every change, add:

- at least one case that must be handled (the attack),
- at least one near miss that must be left alone (safe Markdown that looks similar),
- and, if you add a regex, an adversarial input to the "stays fast" test.

Run `npm test` and `npm run typecheck` before opening a PR.

## Pull requests

- Keep each PR focused on one thing; several small PRs beat one large one.
- Describe what changed and why, with an example input and output.
- All checks must pass: CI runs the type check, tests and build on Node 18, 20, 22 and 24.
- Don't bump the version or edit the changelog; that happens at release time.

## Releases

Releases are automatic. When a push to `main` carries a version that isn't on npm yet, GitHub Actions runs the checks, publishes to npm with provenance, tags the commit and creates a GitHub release.

To release, a maintainer adds a section for the new version at the top of [CHANGELOG.md](CHANGELOG.md), then runs `npm run release` (patch), `npm run release:minor` or `npm run release:major`.

## Code of conduct

Be kind and assume good intent. Everyone taking part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).
