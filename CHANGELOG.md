# Changelog

All notable changes to bola-probe. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## 0.4.0 - 2026-12-24

### Added

- **GraphQL endpoints**: `graphql: /graphql` with a `query` and `variables`, where `{id}` (text) or
  `{id:int}` (a number) is replaced by each object's ID. Requests are `POST`s with a JSON body.
- A GraphQL `200` whose `data` holds no values counts as `enforced`, with the server's first error message
  as the reason; only `data` is compared with the owner's response.
- Mutations and subscriptions are refused unless `--allow-unsafe-methods` is passed.
- Report drafts reproduce GraphQL requests with `curl --data`, and SARIF fingerprints include the object
  for GraphQL findings.
- `examples/ledgerline-graphql.yaml`, a scan of Ledgerline's nested-path BOLA (GQL3).

### Changed

- Object IDs expand `${VAR}` references, like markers and credentials already did.

## 0.3.0 - 2026-12-09

### Added

- **`--drafts DIR`**: one Markdown report draft per vulnerable finding, with steps to reproduce,
  `curl` commands using credential placeholders, the start of the leaked response, remediation and
  references. Credentials echoed back by the API are redacted, and severity is left for you to set.

### Changed

- Findings keep the start of the leaked response in memory for drafts. It is never written to JSON
  or SARIF output.

## 0.2.0 - 2026-12-08

### Added

- **Markers.** An object can list values only its owner should see (`marker:` or `markers:`, with
  `${ENV}` references). Finding one in another identity's 2xx response is reported as `vulnerable`
  even when the body is shaped differently.
- **A reason for every verdict**, shown in the table's new `WHY` column and in JSON as `reason`.
- **`--sarif FILE`**: SARIF 2.1.0 output for GitHub code scanning. Results point at the config line
  that defines the object and carry a stable fingerprint.
- JSON findings include `config_line`.
- CI validates the SARIF output against the official 2.1.0 schema.

### Changed

- The table's `SIMILARITY` column is replaced by `WHY`. The score is still in the JSON output.

## 0.1.0 - 2026-12-03

### Added

- First release: replay object requests across identities and classify each response as
  `vulnerable`, `review`, `enforced` or `no-baseline`; table and JSON output; CI exit codes;
  read-only by default; local demo API with vulnerable and fixed modes.
