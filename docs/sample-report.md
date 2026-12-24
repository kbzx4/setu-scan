# Post-quantum readiness gap report

Mapped to the RBI Q-SAFE SETU roadmap.

- **Generated:** 2026-12-23 23:49 UTC
- **Targets:** tests\\samples
- **Coverage:** 1 files, 0 endpoints

## Executive summary

**Quantum-readiness score: 36/100**

5 distinct assets fall in the first migration window (Dec 2027 - Dec 2028) and need attention first.

| Severity | Fix by | Distinct assets | Occurrences |
| --- | --- | --- | --- |
| CRITICAL | Dec 2027 - Dec 2028 | 5 | 5 |
| HIGH | Dec 2029 | 4 | 4 |
| REVIEW | Manual review | 0 | 0 |
| COMPLIANT | None | 2 | 4 |

## Remediation priorities

| # | Severity | Fix by | Action | Assets | Occurrences |
| --- | --- | --- | --- | --- | --- |
| 1 | CRITICAL | Dec 2027 - Dec 2028 | Replace ECB with AES-256-GCM and a unique nonce per message | AES-128-ECB | 1 |
| 2 | CRITICAL | Dec 2027 - Dec 2028 | Replace MD5 with SHA-256 or SHA-384 (for passwords, use Argon2id or scrypt) | MD5 | 1 |
| 3 | CRITICAL | Dec 2027 - Dec 2028 | Replace public-key encryption with ML-KEM plus AES-256-GCM | RSA | 1 |
| 4 | CRITICAL | Dec 2027 - Dec 2028 | Replace SHA-1 with SHA-256 or SHA-384 (for passwords, use Argon2id or scrypt) | SHA-1 | 1 |
| 5 | CRITICAL | Dec 2027 - Dec 2028 | Enable TLS 1.3 with X25519MLKEM768 and retire older protocol versions | TLS 1.2 | 1 |
| 6 | HIGH | Dec 2029 | Replace with ML-KEM for key establishment or ML-DSA for signatures, using hybrids in transition | ECC (secp256r1), ECDSA (secp256r1), RSA-2048 | 3 |
| 7 | HIGH | Dec 2029 | Plan migration of signatures to ML-DSA (FIPS 204), behind a crypto-agile interface | RSA | 1 |

## Findings

| Severity | Asset | Why | Where |
| --- | --- | --- | --- |
| CRITICAL | AES-128-ECB | ECB mode leaks plaintext patterns | vulnerable_app.py:26 |
| CRITICAL | MD5 | MD5 is a broken hash | vulnerable_app.py:18 |
| CRITICAL | RSA | RSA encryption protects data that can be harvested now | vulnerable_app.py:35 |
| CRITICAL | SHA-1 | SHA-1 is a broken hash | vulnerable_app.py:22 |
| CRITICAL | TLS 1.2 | TLS 1.2 is older than TLS 1.3 and cannot negotiate ML-KEM | vulnerable_app.py:52 |
| HIGH | ECC (secp256r1) | ECC is broken by Shor's algorithm | vulnerable_app.py:40 |
| HIGH | ECDSA (secp256r1) | ECDSA is broken by Shor's algorithm | vulnerable_app.py:44 |
| HIGH | RSA | RSA is broken by Shor's algorithm | vulnerable_app.py:48 |
| HIGH | RSA-2048 | RSA is broken by Shor's algorithm | vulnerable_app.py:31 |
| COMPLIANT | SHA-256 | Quantum-resistant hash | vulnerable_app.py:35, vulnerable_app.py:48, vulnerable_app.py:61 |
| COMPLIANT | AES-256-GCM | 256-bit authenticated encryption | vulnerable_app.py:57 |

## Cryptographic libraries

| Library | Imported at |
| --- | --- |
| cryptography | vulnerable_app.py:9, vulnerable_app.py:10, vulnerable_app.py:11 |
| ecdsa | vulnerable_app.py:12 |
| hashlib | vulnerable_app.py:3 |
| jwt | vulnerable_app.py:7 |
| pycryptodome | vulnerable_app.py:8 |
| ssl | vulnerable_app.py:5 |

## Scope and limits

- Severity follows setu-scan's own mapping of the SETU milestones and is not a compliance certification.
- Static analysis cannot see keys, algorithms or modes that are chosen at run time. Those appear under REVIEW where they were detected at all, and REVIEW items are not scored.

---

*Disclaimer: the quantum-readiness score is a heuristic, not an RBI metric, and the RBI Q-SAFE SETU 2027-2029 milestones are currently committee recommendations rather than a binding circular.*
