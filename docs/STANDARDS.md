# Standards

This project follows published standards, not house rules. Each row names the
standard, where it is published, and the check that enforces it here. Where
nothing enforces a standard yet, the row says so. Sources were last checked on
26 December 2026.

## Python

| Area | Standard | Enforced by |
| --- | --- | --- |
| Layout, imports, names | [PEP 8](https://peps.python.org/pep-0008/) | ruff `E`, `I`, `N`, and `ruff format`, in CI |
| Line length | 100. PEP 8 allows up to 99 by agreement, so this is one over | `ruff format` |
| Docstrings | [PEP 257](https://peps.python.org/pep-0257/), with sections in the [Google style](https://google.github.io/styleguide/pyguide.html#38-comments-and-docstrings) | ruff `D` in CI. **Not yet:** a docstring on every public name (`D1`) |
| Comments | [PEP 8, "Comments"](https://peps.python.org/pep-0008/#comments): complete sentences, kept true to the code, saying why | Review. No tool checks this |
| Exceptions | [PEP 8, "Programming Recommendations"](https://peps.python.org/pep-0008/#programming-recommendations); chain with `raise ... from` ([PEP 3134](https://peps.python.org/pep-3134/)) | ruff `E722`, `B904`, `S110` |
| Type hints | [PEP 484](https://peps.python.org/pep-0484/) and the [typing specification](https://typing.python.org/en/latest/spec/) | mypy with `disallow_untyped_defs`, in CI |
| Packaging | [pyproject.toml specification](https://packaging.python.org/en/latest/specifications/pyproject-toml/); versions and pins follow [PEP 440](https://peps.python.org/pep-0440/) | The install step in CI |

The rule families are listed in `pyproject.toml` under `[tool.ruff.lint]`, with
the reason for each one that is switched off. A finding is fixed, not silenced.
Each `# noqa` in the code gives its reason beside it.

## TypeScript

There is no official TypeScript style guide. The official check is the
compiler.

| Area | Standard | Enforced by |
| --- | --- | --- |
| Type checking | The compiler's [`strict`](https://www.typescriptlang.org/tsconfig/#strict) family, plus `noUncheckedIndexedAccess` | `npm run typecheck` in CI, for the SDK and the console |
| Lint | The recommended rule sets of [ESLint](https://eslint.org/docs/latest/rules/) and [typescript-eslint](https://typescript-eslint.io/users/configs/) | `npm run lint` in CI. **Not yet:** the type-aware set (7 findings in the SDK, 21 in the console) |
| React | [Rules of Hooks](https://react.dev/reference/rules/rules-of-hooks) | `eslint-plugin-react-hooks`, two rules. **Not yet:** its React Compiler rules (2 findings in one hook) |
| Doc comments | `/** ... */` comments in the [TSDoc](https://tsdoc.org/) form | Review |
| Tests | The SDK's tests include a contract file generated from the Python SDK, so the two cannot drift | `npm test` in CI, and a step that fails if the contract file is stale |

## SQL

The SQL language standard is ISO/IEC 9075:2023. It defines the language, not a
style, and no official SQL style guide exists. The database is PostgreSQL,
reached through SQLAlchemy.

| Area | Standard | Enforced by |
| --- | --- | --- |
| Injection | Values travel as bound parameters, never inside the statement text ([OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)) | ruff `S608` in CI |
| The one exception | A table or column name cannot be a bound parameter. The Postgres adapter reads names from the database's own catalogue and quotes them as identifiers | Three `# noqa: S608` in `control_plane/adapters/postgres.py`, each beside the query it covers; tested against a real Postgres in CI |
| Schema changes | Every change is an [Alembic](https://alembic.sqlalchemy.org/en/latest/) migration with a way back | CI applies all migrations to an empty database, reverses them all, and applies them again |
| Queries | Written with [SQLAlchemy 2.0 constructs](https://docs.sqlalchemy.org/en/20/core/sqlelement.html) and checked by mypy | mypy in CI |

## Security

| Area | Standard | Enforced by |
| --- | --- | --- |
| Risk lists | [OWASP Top 10:2025](https://owasp.org/Top10/2025/), [OWASP API Security Top 10, 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) and [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Used as the checklist in review |
| Requirement list | [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) | **Not yet.** The project has not been assessed against it |
| Access control (A01:2025) | Attribute-based decisions, in the terms of [NIST SP 800-162](https://csrc.nist.gov/pubs/sp/800/162/upd2/final): a decision point separate from the enforcement points. A failure denies | The decision and policy tests; `docs/adr/0001` and `0004` |
| Sensitive data sent to a model | Payloads are scanned, then redacted or tokenised, before they leave | The redaction, tokenisation and streaming tests |
| Tool calls by an agent | A proxy for the [Model Context Protocol](https://modelcontextprotocol.io/specification) applies the same decisions to tool calls | The MCP proxy tests |
| Audit trail (A09:2025) | Each decision is recorded in a chain sealed with HMAC ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)) and SHA-256, so an edit or a gap is detectable | The audit tests, including twelve concurrent writers on a real Postgres |
| Unsafe calls (shell, `eval`, weak hashes, unsafe deserialisation) | The [bandit rule set](https://docs.astral.sh/ruff/rules/#flake8-bandit-s) | ruff `S` in CI |
| A03:2025 Software Supply Chain Failures | Python dependencies checked with [pip-audit](https://github.com/pypa/pip-audit), a PyPA tool; JavaScript ones with [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit) | `.github/workflows/deps-audit.yml`, weekly and on dependency changes |
| CI pipeline | [GitHub Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) | Every workflow sets `permissions: contents: read`. Actions not published by GitHub are pinned to a commit. **Not yet:** the same for GitHub's own actions |
| Reporting a flaw | [GitHub security policy](https://docs.github.com/en/code-security/getting-started/adding-a-security-policy-to-your-repository) | `SECURITY.md`, which also lists the known and accepted weaknesses |

## API

| Area | Standard | Enforced by |
| --- | --- | --- |
| API description | [OpenAPI Specification](https://spec.openapis.org/oas/latest.html). FastAPI generates the document, at version 3.1.0 | Generated from the code, so it cannot drift from it |
| HTTP semantics | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) | The API tests assert the status codes |
| Tool-call transport | [JSON-RPC 2.0](https://www.jsonrpc.org/specification), as the Model Context Protocol requires | The MCP framing tests |
| Versions | [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The version is 0.x: the API may still change | Review |

## Containers and delivery

| Area | Standard | Enforced by |
| --- | --- | --- |
| Image | [Docker build best practices](https://docs.docker.com/build/building/best-practices/): a multi-stage build, a slim official base, a non-root user, a health check | CI builds the image on every change. **Not yet:** a Dockerfile linter, and a base image pinned by digest |
| Configuration | [The Twelve-Factor App, III. Config](https://12factor.net/config): settings and keys come from the environment, and the service refuses to start in production without its keys | The settings tests |
| Tests | Every fix comes with a test that fails without it. Tests that need Postgres or Qdrant run against the real services in CI | CI |

## Architecture

No official standard prescribes how to record an architecture. This project
keeps one decision record per significant choice, each with its context, the
decision and its consequences, in [`docs/adr`](adr), and a description of the
whole in [`docs/architecture.md`](architecture.md). The terms decision point
and enforcement point come from NIST SP 800-162 and
[XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html);
the policy language itself is this project's own, not XACML.

## Changes

| Area | Standard | Enforced by |
| --- | --- | --- |
| Commit messages | [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) | Review. Not machine-checked |
| Pull requests | No official standard exists. This project uses GitHub's [pull request template](https://docs.github.com/en/communities/using-templates-to-encourage-useful-issues-and-pull-requests/creating-a-pull-request-template-for-your-repository) | `.github/PULL_REQUEST_TEMPLATE.md`; CI runs on every pull request |
