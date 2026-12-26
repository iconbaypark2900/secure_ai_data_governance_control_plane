## What changes

<!-- One or two sentences. Say what is different after this change. -->

## Why

<!-- The problem this solves. Link the issue if there is one. -->

## How it was checked

<!-- The commands you ran and what they printed. A fix names the test that fails without it. -->

- [ ] `make check` (ruff, mypy and the tests)
- [ ] `npm run typecheck && npm run lint` in `ui` or `sdk/typescript`, if either changed

## Checklist

- [ ] The change does one thing.
- [ ] The title follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), for example `fix: ...` or `docs: ...`.
- [ ] New behaviour has a test. A bug fix has a test that fails without the fix.
- [ ] Docstrings and comments still describe what the code does.
- [ ] No credentials, tokens or real data are in the change, the tests or the logs it writes.
- [ ] A failure on a new path denies; it does not allow.
- [ ] A schema change is an Alembic migration that can be reversed.
- [ ] A significant design choice has a decision record in `docs/adr`.
