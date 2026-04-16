# Zero Trust Network Monitor

An enterprise network security dashboard simulating Zero Trust access control — the same principles behind **Zscaler ZIA/ZPA**, Palo Alto Prisma, and Cloudflare Access.

**Live demo:** [Deploy link coming]

---

## What It Does

- Simulates 2,000+ enterprise access log events across 8 users, 6 devices, 10 applications, and 7 locations
- Enforces **Zero Trust policy**: never trust, always verify — every request is evaluated against role, device, location, and time
- **Risk scores** every access attempt (0–100) based on policy violations
- **Blocks** critical/high risk apps and untrusted actors automatically
- **Challenges** (MFA step-up) borderline access attempts
- Detects **anomalies**: off-hours access, unmanaged devices, untrusted locations, unauthorized app access
- SQL-based access pattern analysis (MTBF-style threat aggregation)

---

## Zero Trust Policy Engine

Every access request is evaluated against 4 factors:

| Factor | Violation | Risk Points |
|--------|-----------|-------------|
| Role not authorized for app | unauthorized_app_access | +40 |
| Unmanaged device | unmanaged_device | +25 |
| Untrusted location | untrusted_location | +20 |
| Off-hours access (outside 8am-6pm) | off_hours_access | +10 |
| Critical risk app | — | +30 |

**Decision logic:**
- Score ≥ 80 or critical app → **BLOCK**
- Score ≥ 40 → **CHALLENGE** (MFA step-up)
- Score < 40 → **ALLOW**

---

## Tech Stack

| Layer | Tools |
|-------|-------|
| Data generation | Python |
| Storage | SQLite |
| Policy analysis | SQL, Pandas |
| Dashboard | Streamlit, Plotly |

---

## Run Locally

```bash
pip install -r requirements.txt
python3 run.py
```

Data is auto-generated on first run. Dashboard launches at `localhost:8501`.

---

## Project Structure

```
zero-trust-monitor/
├── src/
│   ├── generate_traffic.py   # Synthetic enterprise access log generation
│   ├── policy_engine.py      # SQL-based Zero Trust policy analysis
│   └── dashboard.py          # Streamlit interactive dashboard
├── run.py                    # Single-command pipeline
└── requirements.txt
```

---

## Relevant For

Cybersecurity engineering roles, network security, Zero Trust architecture, Zscaler/Palo Alto/Cloudflare, security software engineering positions.
