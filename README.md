# setu-scan

`setu-scan` finds the cryptography in a codebase and on live TLS endpoints, writes it out as a
CycloneDX 1.6 Cryptographic Bill of Materials (CBOM), and maps each finding to the migration
milestones in the Reserve Bank of India's Q-SAFE SETU framework (December 2026).

## Install

Requires Python 3.11 or newer. Works on Windows and on Linux, including WSL. From a copy of this
repository:

```
pip install -e .
```

Code scans run entirely on your machine and make no network connections.

To check for hybrid ML-KEM support, `setu-scan tls` also needs OpenSSL 3.5 or newer on `PATH`. If
several copies are installed it uses the newest; set `SETU_OPENSSL` to choose one yourself. Without
it, everything else still works and the ML-KEM check is reported as skipped.

## Use

```
setu-scan code ./my-service
setu-scan tls api.example.in api.example.in:8443
setu-scan full --path ./my-service --domains api.example.in,pay.example.in \
    --out-cbom cbom.json --out-report report.md
```

Try it on the bundled sample, which is vulnerable on purpose:

```
setu-scan code tests/samples
```

The result is in [docs/sample-report.md](docs/sample-report.md) and
[docs/sample-cbom.json](docs/sample-cbom.json).

| Option | Commands | Effect |
| --- | --- | --- |
| `--out-cbom FILE` | `code`, `tls`, `full` | Write a CycloneDX 1.6 CBOM |
| `--out-report FILE` | all | Write a Markdown gap report |
| `--domains HOSTS` | `full`, `import` | Comma-separated hosts to probe |
| `--timeout SECONDS` | `tls`, `full`, `import` | Time allowed per connection (default 10) |
| `--no-gitignore` | `code`, `full` | Also scan files excluded by `.gitignore` |

`.gitignore` is respected by default, and local `.env` and key files are usually listed there. Use
`--no-gitignore` when you want them checked.

Only probe endpoints you are authorised to test. The TLS probe makes ordinary handshakes and sends
no application data.

Exit codes: `0` the scan ran (whatever it found), `1` nothing could be scanned or an imported CBOM
lists no cryptography, `2` bad arguments, an unreadable CBOM, or an output file could not be written.

## Use a CBOM from another tool

If you already make CBOMs with [cdxgen](https://github.com/cdxgen/cdxgen) or
[CBOMkit](https://github.com/cbomkit/cbomkit), `setu-scan import` turns them into the same report.
Those tools cover more languages, key stores and container images.

```
cdxgen --include-crypto --evidence --deep -o cbom.json ./my-service
cbomkit scan code ./my-service -o cbom.json

setu-scan import cbom.json --domains api.example.in --out-report report.md
```

It reads CycloneDX JSON (1.6 and 1.7, not XML), and you can pass several files at once. Tested with
cdxgen 13.11 and CBOMkit 3.0 beta 3.

- The report can only be as good as the CBOM. A tool that could not analyse your code may still
  report success and write a CBOM without any cryptography, so `setu-scan` treats that as a failure.
  For Java, cdxgen needs a JDK.
- An algorithm name that `setu-scan` does not recognise goes to REVIEW under its original name.
- A CBOM does not say whether a live endpoint supports hybrid ML-KEM. Use `--domains` to check.

## How findings are classified

| Severity | Fix by | What lands here |
| --- | --- | --- |
| CRITICAL | Dec 2027 - Dec 2028 | Public endpoints without hybrid ML-KEM, TLS below 1.3, RSA encryption, RSA/ECC private keys in the codebase, P-256 CA certificates (fix by 15 Mar 2027, see below), public leaf certificates with non-standard key types, RSA/DSA/DH below 2048 bits, MD5, SHA-1, ECB mode, obsolete ciphers such as 3DES and RC4 |
| HIGH | Dec 2029 | Other RSA, ECDSA, ECDH, EdDSA, DSA and DH use, AES-128, internal endpoints without hybrid ML-KEM, other certificates, including public RSA, P-256, P-384 and P-521 leaves |
| REVIEW | - | Not enough information to decide: algorithms only named in text or checksums, unknown AES key size, AES-256 without authentication, key files that could not be read, an ML-KEM check that was skipped or unclear |
| COMPLIANT | - | AES-256-GCM (and other AEAD modes), ChaCha20-Poly1305, SHA-256/384/512, SHA-3, ML-KEM, ML-DSA, FN-DSA, SLH-DSA, TLS 1.3 with hybrid ML-KEM |

An endpoint counts as public when the address it resolves to is globally routable.

The **quantum-readiness score** is a heuristic of this tool, not an RBI metric. It averages distinct
assets (COMPLIANT 100, HIGH 50, CRITICAL 0) and is capped at 49 while anything is CRITICAL and at 79
while anything is HIGH. REVIEW items are not scored. Public CAs do not generally issue ML-DSA
certificates yet, so 79 is currently the most a public endpoint can reach.

**P-256 CA keys** have their own deadline. Chrome, Edge, Firefox and Apple have announced that they
will stop trusting CA certificates with an ECDSA P-256 key on 15 March 2027
([Chrome](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o),
[Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/),
[Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c),
[Apple](https://github.com/apple/apple-root-program/commit/cd39a393402bfaab4c14a982fffab7a03e223b62)).
This applies to publicly trusted CAs; Chrome exempts private PKIs. A site's own P-256 key is not
affected, so P-256 leaves are HIGH, but Chrome and Edge recommend moving those off P-256 too. `setu-scan` flags every P-256 CA
certificate it sees and says when it could not tell whether the CA is public. It checks the chain
the server sends, so it will miss a P-256 root that the server leaves out.

The SETU milestones are currently committee recommendations, not a binding RBI circular, and this
mapping is an interpretation of them. Check it against the RBI report before using it as compliance
evidence.

## What it cannot see

- Algorithms, keys and modes chosen at run time, or passed between files.
- On [CryptoAPI-Bench](https://github.com/CryptoAPI-Bench/CryptoAPI-Bench) it flags 70 of the 80
  flawed files in the broken hash, broken cipher and ECB groups. The other 10 are helper classes in
  which no weak algorithm is named, because the caller passes it in from another file.
- Languages other than Python are matched by pattern, not parsed, so expect some false positives,
  for example a variable called `md5Hash`. Algorithms that are only named in prose, such as
  translations and error messages, go to REVIEW and are left out of the CBOM.
- The TLS probe records the version and cipher the server picks for a modern client. It does not list
  every older version the server would also accept.
- Password-protected keys and keystores are listed but not opened.

Reports and CBOMs never contain key material, but they do list where weak cryptography is. Handle
them as sensitive.

## Layout

```
setu_scan/
  scanner_static.py  Python AST, multi-language patterns, key and certificate files
  scanner_tls.py     live endpoint probe
  setu_mapper.py     SETU classification, terminal output, Markdown report
  cbom_export.py     CycloneDX 1.6 output
  cbom_import.py     reads CBOMs made by other tools
  models.py          shared data models
  algorithms.py      algorithm name normalisation
  certs.py           certificate and key parsing
  cli.py             command line
```

## Develop

```
pip install -e ".[dev]"
pytest
mypy
```

The tests need no internet access. They check CBOM output against the official CycloneDX 1.6 schema,
which is bundled in `tests/schema` (Apache-2.0, from the
[CycloneDX specification](https://github.com/CycloneDX/specification) repository).

## Licence

Apache-2.0. See [LICENSE](LICENSE). This project is not affiliated with or endorsed by the Reserve
Bank of India.
