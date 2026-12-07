# Security and Educational Use Policy

The code and attack payloads in this repository (`seg2102-injection-study`) were created solely for educational and research purposes in the university database course (SEG2102) to compare and evaluate SQL and NoSQL injection attack mechanisms and defense techniques.

## Compliance Rules
1. All experiments and attack requests must be executed exclusively against the local environment (Docker containers bound to `127.0.0.1`).
2. All Docker Compose port bindings are restricted to `127.0.0.1` so that no services are exposed to external networks.
3. Using the intentionally vulnerable implementations (L0 endpoints) or attack payloads in this repository against unauthorized external systems or production environments is strictly prohibited.
