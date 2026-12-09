# Security Policy

## Reporting a Vulnerability

Please do not open a public issue for a suspected security vulnerability.

Use GitHub's private vulnerability reporting for this repository once enabled. Include:

- affected component and versions
- reproduction steps or proof of concept
- impact assessment
- suggested mitigation when available

Provide a safe test environment and redact credentials, production data, and secrets.

## Production Guidance

SHADOWWATCH is designed for controlled, self-hosted security operations. Deploy it behind HTTPS, restrict database access, protect `.env`, rotate API credentials, and review audit logs regularly.
