# cspforge-audit

A zero-dependency **Python** OWASP-aligned **Content-Security-Policy (CSP)** directive analyzer that scores header strings (`0–100`) and highlights XSS and clickjacking weaknesses with actionable remediation guidance.

## Analysis Flowchart
```mermaid
flowchart TD
  A["Raw CSP Header String"] --> B["parse_csp(): Directive Map"]
  B --> C{"Header Empty?"}
  C -->|Yes| D["Score = 0 (Missing CSP)"]
  C -->|No| E["Start Score = 100"]
  E --> F["Check default-src (-20 if missing)"]
  F --> G["Check object-src 'none' (-15)"]
  G --> H["Check frame-ancestors (-10)"]
  H --> I["Check script-src: 'unsafe-inline' (-30), 'unsafe-eval' (-25), '*' (-25)"]
  I --> J["Clamp Score (0-100) & Return Issues"]
```

## Key Checks
- Verified `100/100` score on strict policies (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`).
- Strongly penalizes legacy/dangerous directives (`'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`).

## Run & Test
```bash
python -m pytest -v
```

## License
MIT License — Copyright (c) 2026 Sathiyapriya S.
