# Vulnerable Test App

Intentionally vulnerable Python application for testing security scanner behavior in this repository.

**DO NOT use this code in production.** Files in this app include deliberate vulnerabilities.

## Vulnerabilities Included

| File | Vulnerability | CWE |
|------|--------------|-----|
| src/login.py | SQL Injection | CWE-89 |
| src/login.py | Hardcoded Credentials | CWE-798 |
| src/login.py | Weak Crypto (MD5) | CWE-327 |
| src/api.py | XSS | CWE-79 |
| src/api.py | Command Injection | CWE-78 |
| src/api.py | Path Traversal | CWE-22 |
| src/api.py | SSRF | CWE-918 |
| src/api.py | XXE | CWE-611 |
| src/api.py | Insecure Deserialization | CWE-502 |
| src/api.py | Open Redirect | CWE-601 |
| src/config.py | Hardcoded AWS Keys | CWE-798 |
| src/config.py | Hardcoded DB Password | CWE-798 |
| src/config.py | Hardcoded GitLab Token | CWE-798 |
| src/config.py | Hardcoded JWT Secret | CWE-798 |
