# Shared test fixtures of the security reports

The files below, in `src/features/reports/`, are copies of kemlock-core's, taken at the core commit
that this repository pins for the security reports (the contract is `docs/security-reports.md` in
kemlock-core). Never edit one here. When core changes a file, copy it again and update the SHA-256
constants in `strength/estimator.test.ts`, `data.test.ts` and `vectors.test.ts`.

| Here | In kemlock-core |
| --- | --- |
| `strength/strength_data.json` | `data/reports/strength_data.json` |
| `fixtures/strength.json` | `test/vectors/reports/strength.json` |
| `fixtures/strength_case.json` | `test/vectors/reports/strength_case.json` |
| `data/breaches.json`, `data/two_factor.json`, `data/passkeys.json` | `data/reports/breaches.json`, `two_factor.json`, `passkeys.json` |
| `vectors/phase1/*.json` | `test/vectors/reports/phase1/*.json` |
| `vectors/phase2/*.json` | `test/vectors/reports/phase2/*.json` |

The copies must equal core's files byte for byte at the pinned commit: `sha256sum` of a file in core
and here gives the same line. `vectors.test.ts` runs every case of `vectors/phase1/` and `vectors/phase2/`, with the `phase` of each
file's header, and again with the logins and dated items in reverse order, as core's runner does.
