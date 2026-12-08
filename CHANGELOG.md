# Changelog

All notable changes to bola-probe. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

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
