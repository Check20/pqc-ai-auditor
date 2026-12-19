# PQC & AI Agent Security Auditor

Lightweight Python toolkit combining Post-Quantum Cryptography (PQC) Cryptographic Bill of Materials (CBOM) discovery with AI Agent attack surface analysis.

## Standards Covered
- NIST FIPS 203 (ML-KEM)
- NIST FIPS 204 (ML-DSA)
- NIST IR 8547
- OWASP Top 10 for LLM Applications

## Quick Start (Termux / Linux)
pkg install -y python-cryptography openssl
python3 -m venv --system-site-packages venv
source venv/bin/activate
python3 src/auditor.py --targets cloudflare.com github.com --scan-dir . --out reports/test_run.json --md reports/test_run.md
