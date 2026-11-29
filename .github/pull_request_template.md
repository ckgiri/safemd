## What this changes

<!-- One or two sentences, with an example input and output. Link the issue it fixes, e.g. "Fixes #12". -->

## Checklist

- [ ] `npm test`, `npm run typecheck` and `npm run build` pass
- [ ] Tests for the case that must be handled, and a near miss that must be left alone
- [ ] Any new regex has bounded quantifiers, and an adversarial input in the "stays fast" test
- [ ] `sanitize(sanitize(x))` still equals `sanitize(x)`
- [ ] Code blocks and inline code are still left untouched
