# Code quality

The pull request workflow checks changed files. The daily workflow checks the whole repository,
including duplicate code. Both use the rule files at the repository root. Review the Super-linter
summary even when the job succeeds. Lint findings are advisory.

## Python dependencies

Manage Python dependencies in the root `pyproject.toml`. Core reporting uses Click; the optional
`openai` extra contains the OpenAI SDK and its HTTPX pin. Commit `uv.lock` alongside dependency
changes so every run uses the same resolved versions. Renovate manages the manifest and lockfile.
This is an unpublished dependency environment; GBS release versions remain in `version.txt`.

With uv installed, run these commands from the repository root to install the core dependencies and
run the Python tests:

```bash
uv sync --locked
uv run --locked python -m unittest discover -s test -p 'test_*.py'
```

To also work on the optional AI summary, install the extra:

```bash
uv sync --locked --extra openai
```

Use `uv add PACKAGE` for a core dependency or `uv add --optional openai PACKAGE` for the AI summary.
After manually editing `pyproject.toml`, run `uv lock` and commit both files. Use `uv lock --check`
to verify the lockfile is current.

The actions sync from their own repository root with `--locked` and use dedicated virtual
environments under the runner's temporary directory. Analyze selects the `openai` extra when
`OPENAI_API_KEY` is set; live reporting installs only the core dependencies. Scripts continue to run
from the checkout using the corresponding environment's Python interpreter.

## Formatting

Run these commands from the repository root in a clean checkout with Ruff, Prettier 3 and shfmt
installed. Review the diff before committing.

```bash
ruff check --fix analyze common test
ruff format analyze common test
prettier --write '**/*.{js,json,md,yml,yaml}'
shfmt -w .devcontainer/setup-git.sh .githooks/prepare-commit-msg common/*.sh test/*.sh
```

Prettier wraps Markdown prose at 100 columns and leaves fenced examples alone. Release Please owns
the changelog. Keep the single quotes around image pins so the Renovate manager can match them.

## Checks

```bash
mypy analyze common test
yamllint -c .yaml-lint.yml .
actionlint
zizmor --offline --config zizmor.yaml .github/workflows/*.yaml */action.yaml
shellcheck .devcontainer/setup-git.sh .githooks/prepare-commit-msg common/*.sh test/*.sh
markdownlint -c .markdown-lint.yml '*.md' 'rules/*.md' 'protect/*.md'
```

Ruff handles Python linting, import sorting and formatting. Mypy checks function bodies, including
unannotated helpers. JSCPD flags duplicate blocks of at least 12 lines and 100 tokens to allow short
repeated workflow settings. Keep any exceptions specific to the rule and explain why they apply.
