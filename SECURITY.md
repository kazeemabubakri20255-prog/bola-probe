# Security Policy

## Reporting a vulnerability

If you find a security problem in bola-probe itself (for example, a way a malicious server response could
make the tool leak credentials or write files), please report it privately through GitHub:
**Security → Report a vulnerability** on this repository. Please don't open a public issue.

Include the version (`bola-probe --version`), the configuration you used with tokens removed, and steps
to reproduce. You should get a response within a week.

## Scope

In scope: the bola-probe code and its handling of configuration, credentials and server responses.

Out of scope: findings in APIs you scanned *with* bola-probe. Report those to the owners of those APIs.

## Using the tool responsibly

Only scan APIs you own or have written permission to test. The tool sends read-only methods unless
`--allow-unsafe-methods` is set. Keep tokens in environment variables (`${VAR}` in the config), not in
committed files.
