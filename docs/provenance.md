# Provenance check

Last run: October 2026, after the code-reduction series (ServeMux, slog, the public `strict` and
`opaclient` packages, pemhelper, test tables, the complexity split). Scope: every tracked file
except LICENSE.txt, LICENSES/, THIRD_PARTY_LICENSES and go.sum; files SCANOSS skips (`examples/`)
were scanned from a flattened copy with `--all-extensions`.

## Tools

- **SCANOSS** (scanoss-py 1.54.3, free public API): snippet and file matching.
- **ScanCode toolkit** 32.5.0 (`scancode -clp`): license texts, copyright notices, authors,
  package manifests.

## Results

- **ScanCode**: the only copyright and license notices are the project's own (REUSE.toml and the
  License section of README.md). The license names it reports without text are the go-licenses
  allowlist (scripts/third-party-licenses.sh, Makefile, licenses_test.go, README.md) and the word
  "GPL" in the CI release job.
- **SCANOSS**: the remaining matches are expected:

  | File | Match | Why it is kept |
  |---|---|---|
  | many files (e.g. caCertificate.go, main.go, OneCa_test.go) | `tomaluca95/simple-ca`, `tomaluca95/simple-cli-ca` | The author's own earlier publications of this code. |
  | go.mod | dependency `require` lines | Dictated by the dependencies. |
  | strict/strict.go | token-loop JSON decode (34%) | The standard `encoding/json` Decoder idiom. |
  | opaclient/opaclient_test.go | `httptest` server setup (24%) | Test boilerplate. |
  | internal/caissuingprocess/testca_test.go | self-signed `x509.Certificate` template (35–40%) | Standard fields set the usual way. |

  Earlier matches against third-party code (Windows file lock and DACL calls, the log-level
  switch, key usage tables, two test layouts) were rewritten and no longer match.
