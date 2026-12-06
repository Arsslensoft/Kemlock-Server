# Password strength estimator

A TypeScript port of zxcvbn 4.4.2's guess estimation (the matchers and `most_guessable_match_sequence`),
as `docs/security-reports.md` section 5 of kemlock-core fixes it. Feedback and crack times are left
out. `matching.ts` and `scoring.ts` follow `lib/matching.js` and `lib/scoring.js` of the original, in
the same order of matchers, dictionaries and matches; `estimator.ts` adds the input caps (100 code
points for a password and for each of at most 20 user inputs), the fixed reference year 2026 and
the score. `index.ts` loads `strength_data.json` on first use, as a chunk of its own.

`strength_data.json` and `../fixtures/strength.json` are copies of kemlock-core's
`data/reports/strength_data.json` and `test/vectors/reports/strength.json`. They must equal core's files
at the commit this repository pins: `estimator.test.ts` checks their SHA-256 against constants, and
runs every vector.

## Licence

The estimation is derived from zxcvbn, and the word lists in `strength_data.json` are trimmed from it:

    The MIT License (MIT)

    Copyright (c) 2012-2016 Dan Wheeler and Dropbox, Inc.

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
    associated documentation files (the "Software"), to deal in the Software without restriction,
    including without limitation the rights to use, copy, modify, merge, publish, distribute,
    sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or
    substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
    NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
    DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
    OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
