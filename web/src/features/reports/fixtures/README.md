# Shared test fixtures of the security reports

The files below, in `src/features/reports/`, are copies of kemlock-core's, taken at the core commit
that this repository pins for the security reports (the contract is `docs/security-reports.md` in
kemlock-core). Never edit one here. When core changes a file, copy it again and update the SHA-256
constants in `strength/estimator.test.ts`, `data.test.ts`, `vectors.test.ts` and `spaceReportSeal.test.ts`.

| Here | In kemlock-core |
| --- | --- |
| `strength/strength_data.json` | `data/reports/strength_data.json` |
| `fixtures/strength.json` | `test/vectors/reports/strength.json` |
| `fixtures/strength_case.json` | `test/vectors/reports/strength_case.json` |
| `data/breaches.json`, `data/two_factor.json`, `data/passkeys.json` | `data/reports/breaches.json`, `two_factor.json`, `passkeys.json` |
| `vectors/phase1/*.json` | `test/vectors/reports/phase1/*.json` |
| `vectors/phase2/*.json` | `test/vectors/reports/phase2/*.json` |
| `fixtures/phase3/space-report-meta.json` | `test/fixtures/reports/phase3/space-report-meta.json` |

The copies must equal core's files byte for byte at the pinned commit: `sha256sum` of a file in core
and here gives the same line. `vectors.test.ts` reads the `format` of each file in `vectors/phase1/` and `vectors/phase2/` first (contract section 1) and runs
the three it knows:
- `kemlock-report-vectors` (engine): every case with the `phase` of the file's header, and again with the logins and dated items in
  reverse order, as core's runner does, except in a file that says `"orderSensitive": true` (`phase2/dated_duplicates.json`);
- `kemlock-report-link-vectors` (`phase2/links.json`): `publicHostname`, `changePasswordUrl` and `siteUrl` of `links.ts`;
- `kemlock-report-builder-vectors` (`phase2/dated_builder.json`): `expiresAtOfDate`, `cardExpiresAt` and `identityExpiry` of `expiry.ts`.

`fixtures/phase3/space-report-meta.json` is core's known-answer fixture for the sealed report data of a space
(section 13.4 of the contract), copied from core's `test/fixtures/reports/phase3/space-report-meta.json`, SHA-256 `0345aef1f68ce17d24633028431fa6cd424e5381c98151b18d39df7b9d47f161`. It is kept
out of `vectors/` because it holds no engine cases. `spaceReportSeal.test.ts` opens each case and seals the same
text with the same nonce to the same bytes.
