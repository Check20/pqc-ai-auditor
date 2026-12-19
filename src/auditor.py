import argparse
import json
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa

LLM_PATTERNS = re.compile(
    r"(openai|anthropic|google\.genai|langchain|ollama|llama|gemini|mcp_server|tool_call)",
    re.IGNORECASE,
)
PRIVILEGE_PATTERNS = re.compile(
    r"(subprocess\.|os\.system|eval\(|exec\(|private_key|PRIVATE_KEY|MNEMONIC|API_KEY|\.env|web3|ccxt)",
    re.IGNORECASE,
)
HARDCODED_SECRET_PATTERNS = re.compile(
    r"(0x[a-fA-F0-9]{64}|sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{35})"
)


def inspect_tls_pqc(host: str, port: int = 443, timeout: int = 6) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                cert = x509.load_der_x509_certificate(der_cert)
                pub_key = cert.public_key()

                if isinstance(pub_key, rsa.RSAPublicKey):
                    algo = f"RSA-{pub_key.key_size}"
                    pqc_risk = "CRITICAL"
                    recommendation = "Migrate key exchange to X25519MLKEM768 (FIPS 203) and signatures to ML-DSA (FIPS 204)."
                elif isinstance(pub_key, ec.EllipticCurvePublicKey):
                    algo = f"ECC-{pub_key.curve.name}"
                    pqc_risk = "CRITICAL"
                    recommendation = "Shor's algorithm breaks ECC. Adopt hybrid TLS (X25519+ML-KEM-768)."
                elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                    algo = type(pub_key).__name__.replace("PublicKey", "")
                    pqc_risk = "HIGH"
                    recommendation = "Plan transition to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
                elif isinstance(pub_key, dsa.DSAPublicKey):
                    algo = f"DSA-{pub_key.key_size}"
                    pqc_risk = "CRITICAL"
                    recommendation = "Legacy algorithm. Deprecate immediately and transition to PQC standards."
                else:
                    algo = type(pub_key).__name__
                    pqc_risk = "REVIEW"
                    recommendation = "Verify algorithm quantum resistance against NIST IR 8547."

                return {
                    "target": f"{host}:{port}",
                    "tls_version": tls_version,
                    "cipher_suite": cipher[0] if cipher else "UNKNOWN",
                    "public_key_algorithm": algo,
                    "not_valid_after": cert.not_valid_after_utc.isoformat(),
                    "hndl_quantum_risk": pqc_risk,
                    "nist_pqc_action": recommendation,
                }
    except Exception as exc:
        return {"target": f"{host}:{port}", "error": str(exc), "hndl_quantum_risk": "UNREACHABLE"}


def load_targets(cli_targets: list, targets_file: str | None) -> list:
    targets = list(cli_targets or [])
    if targets_file:
        path = Path(targets_file)
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#") and cleaned not in targets:
                    targets.append(cleaned)
    return targets


def scan_ai_agent_surface(directory: str) -> list:
    findings = []
    ignore_dirs = {"venv", ".git", "__pycache__", "node_modules", ".venv"}
    ignore_files = {"auditor.py"}
    exts = {".py", ".js", ".ts", ".sh"}

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fname in files:
            if fname in ignore_files:
                continue
            fpath = Path(root) / fname
            if fpath.suffix not in exts:
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            llm_hits = sorted(set(LLM_PATTERNS.findall(content)))
            priv_hits = sorted(set(PRIVILEGE_PATTERNS.findall(content)))
            secret_hits = len(HARDCODED_SECRET_PATTERNS.findall(content))

            if llm_hits or priv_hits or secret_hits:
                risk = "LOW"
                if secret_hits > 0:
                    risk = "CRITICAL"
                elif llm_hits and priv_hits:
                    risk = "HIGH"
                elif llm_hits or priv_hits:
                    risk = "MEDIUM"

                findings.append(
                    {
                        "file": str(fpath),
                        "risk_level": risk,
                        "ai_agent_indicators": llm_hits,
                        "privileged_capabilities": priv_hits,
                        "potential_hardcoded_secrets": secret_hits,
                    }
                )
    return findings


def render_markdown_report(report: dict) -> str:
    lines = [
        "# PQC CBOM & AI Agent Security Audit Report",
        "",
        f"- **Generated (UTC):** {report['generated_at']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "## TLS / HNDL Exposure (CBOM)",
        "| Target | TLS | Key Algorithm | HNDL Risk | Expires (UTC) |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in report["cbom_tls_results"]:
        if "error" in item:
            lines.append(f"| {item['target']} | ERR | - | UNREACHABLE | {item['error']} |")
        else:
            lines.append(
                f"| {item['target']} | {item['tls_version']} | {item['public_key_algorithm']} | {item['hndl_quantum_risk']} | {item['not_valid_after']} |"
            )

    lines.extend(["", "## AI Agent Attack Surface", ""])
    findings = report["ai_agent_surface_findings"]
    if not findings:
        lines.append("No high-risk local agent/secret patterns detected.")
    else:
        for f in findings:
            lines.append(
                f"- **{f['file']}** (`{f['risk_level']}`) — secrets: {f['potential_hardcoded_secrets']}, LLM: {f['ai_agent_indicators']}, privileges: {f['privileged_capabilities']}"
            )

    lines.extend(
        [
            "",
            "## Remediation Guidance",
            "- **HNDL / TLS:** Prioritize hybrid key exchange (e.g., X25519MLKEM768) on internet-facing gateways and inventory certificates ahead of deprecation deadlines.",
            "- **Agent Privileges:** Replace `os.system` or unrestricted `eval`/`exec` with allowlisted subprocess calls, sandboxing, and least-privilege tool scopes.",
            "- **Secrets Hygiene:** Rotate any exposed keys immediately, keep credentials in `.env` or secret managers, and enforce pre-commit/CI secret scanning.",
        ]
    )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="PQC CBOM & AI Agent Attack Surface Auditor")
    parser.add_argument("--targets", nargs="*", default=[])
    parser.add_argument("--targets-file", default=None)
    parser.add_argument("--scan-dir", default=".")
    parser.add_argument("--out", default="reports/audit_report.json")
    parser.add_argument("--md", default="reports/audit_report.md")
    parser.add_argument("--fail-on-critical", action="store_true")
    args = parser.parse_args()

    targets = load_targets(args.targets, args.targets_file)
    cbom_results = [inspect_tls_pqc(t) for t in targets]
    findings = scan_ai_agent_surface(args.scan_dir)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "standards": [
            "NIST FIPS 203 (ML-KEM)",
            "NIST FIPS 204 (ML-DSA)",
            "NIST IR 8547",
            "OWASP LLM Top 10",
        ],
        "cbom_tls_results": cbom_results,
        "ai_agent_surface_findings": findings,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_path = Path(args.md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    print(f"[+] JSON report: {out_path}")
    print(f"[+] MD report:   {md_path}")
    for item in cbom_results:
        if "error" in item:
            print(f"  [!] {item['target']} -> ERROR: {item['error']}")
        else:
            print(
                f"  [*] {item['target']} | {item['tls_version']} | {item['public_key_algorithm']} | HNDL Risk: {item['hndl_quantum_risk']}"
            )
    print(f"  [*] AI/Privilege local files flagged: {len(findings)}")

    if args.fail_on_critical:
        has_critical_tls = any(r.get("hndl_quantum_risk") == "CRITICAL" for r in cbom_results)
        has_critical_ai = any(f.get("risk_level") == "CRITICAL" for f in findings)
        if has_critical_tls or has_critical_ai:
            print("[!] Failing due to --fail-on-critical threshold.")
            sys.exit(1)


if __name__ == "__main__":
    main()
