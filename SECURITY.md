# Security Policy

## Reporting a Vulnerability
Please report security issues privately via email before public disclosure.

## Production Hardening Checklist
- Rotate all demo API keys and HMAC secrets in `billing.c` and `aegis_gateway.py`.
- Replace self-signed TLS certificates with CA-issued certificates (enable mTLS for internal Control Plane links).
- Do not expose raw TCP `:9001` or `UART1 :9000` to the public internet; keep them on an isolated management network.
