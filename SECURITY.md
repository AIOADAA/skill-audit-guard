# Security policy

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for security issues in the scanner, report renderers, hook, or composite action. Include the affected version, a concise impact description, expected behavior, and a minimal synthetic fixture. Keep credentials, private bundles, and production data out of the report. [Report a vulnerability privately](https://github.com/AIOADAA/skill-audit-guard/security/advisories/new)

Use public issues for sanitized false positives and general rule feedback.

## Audit boundaries

The scanner performs bounded, offline static triage and reads candidates as data. Reports omit matched source text and may include sensitive filenames. Review paths before sharing reports. Treat a PASS as evidence of the checks performed and review a bundle before granting it access to tools or credentials. [Detection rules and coverage](docs/RULES.md)
