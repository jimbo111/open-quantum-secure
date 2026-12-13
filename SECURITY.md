# Security policy

## Reporting a vulnerability

Report security issues privately through GitHub:
[**Report a vulnerability**](https://github.com/jimbo111/open-quantum-secure/security/advisories/new)
(the repository's Security tab). Do not open a public issue, pull request
or discussion for a suspected vulnerability.

Include what you can of:

- the affected version (`oqs-scanner version`) or commit, and how you run it
  (binary, `go install`, the Docker image or the GitHub Action);
- the steps, input files or command line that reproduce it;
- what an attacker gains, for example code execution, reading or writing
  files outside the scanned tree, a network request to an attacker-chosen
  host, or findings hidden from the report.

The report and the discussion stay private until a fix is released. You
will be credited in the advisory unless you ask not to be.

## Supported versions

Fixes are released for the latest `v2` release only. The floating `v2` tag
of the GitHub Action and the `latest` container image follow it.

## Scope

In scope: the `oqs-scanner` CLI, the GitHub Action (`action.yml`,
`entrypoint.sh`), the container image, `install.sh`, the GitLab CI template
and the pre-commit hooks in this repository.

Out of scope: vulnerabilities in the external engines the scanner runs
(ast-grep, semgrep, syft, cdxgen, cipherscope, cryptoscan, cryptodeps,
cbomkit-theia). Report those to their projects. A bug in how this scanner
invokes them, such as an argument injection, is in scope.

A scanner that misses or misclassifies cryptography is a correctness bug,
not a vulnerability; report it as a normal issue unless the miss can be
triggered on purpose to hide findings from a gate.
