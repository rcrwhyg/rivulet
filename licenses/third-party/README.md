# Third-party license texts

Approved external dependencies must keep a verbatim copy of their upstream
license text in this directory, for example
`licenses/third-party/example-c-library.txt`.

Each file must:

- be checked in with the repository;
- be non-empty and match the upstream license text;
- have its lowercase SHA-256 recorded as `license_sha256` in
  `policy/deny.toml`;
- be named in `THIRD_PARTY_NOTICES.md` together with the SPDX license
  expression.

No external dependency is currently approved.
