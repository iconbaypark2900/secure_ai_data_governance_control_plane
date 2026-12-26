# Contributing

## Set up

```bash
make install     # virtualenv, the project and its SDK
make secrets     # generate the local keys into .env
```

## Before you open a pull request

```bash
make check       # ruff, mypy and the tests: what CI runs for Python
```

If you changed `ui` or `sdk/typescript`, also run in that folder:

```bash
npm run typecheck && npm run lint
npm test         # sdk/typescript only
```

CI runs the same commands, then the tests that need a real Postgres and
Qdrant, a round trip of the migrations, and a build of the image. A pull
request is merged only when CI passes.

## Rules

- Follow the published standards listed in [docs/STANDARDS.md](docs/STANDARDS.md).
  They are enforced by the checks above, not by taste.
- Fix a finding; do not silence it. A `# noqa` needs its reason beside it.
- A bug fix comes with a test that fails without it.
- Fail closed. An error on the decision path denies; it never allows.
- A schema change is an Alembic migration with a working downgrade.
- A significant design choice gets a decision record in [docs/adr](docs/adr).
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):
  `fix: ...`, `feat: ...`, `docs: ...`, `test: ...`, `chore: ...`.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
