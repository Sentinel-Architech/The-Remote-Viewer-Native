# Security

## Report a problem
Please do **not** open a public issue for a security problem.
Use GitHub's private report instead: **Security** tab -> **Report a vulnerability**.

Please include:
- what you found and where (file, line, or page)
- steps to show it
- what could go wrong

We will reply as soon as we can. Please give us time to fix it before you share it.

## What we do
- Secrets scan (gitleaks), code scan (Semgrep / CodeQL), and dependency updates (Dependabot) are the standing practice on this repo when GitHub Actions runs.
- Plainly stated: Actions minutes stand exhausted, and continuous integration stands red until Jan 1, 2027, when the minutes return. Until then those scans are not running — no scan is claimed here that is not running.
- No tokens, keys, or personal data belong in this repo.
