# Code quality

The pull request workflow checks changed files. The daily workflow checks the whole repository,
including duplicate code. Both use the rule files at the repository root. Review the Super-linter
summary even when the job succeeds. Lint findings are advisory.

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
