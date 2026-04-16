"""
Zero Trust Network Monitor — Traffic Log Generator

Simulates realistic enterprise network traffic logs across users, devices,
applications, and locations. Injects policy violations and anomalies to
mirror what Zscaler ZIA/ZPA sees in production environments.
"""

import random
import sqlite3
import json
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

# ─── Simulated Enterprise Data ────────────────────────────────────────────────

USERS = [
    {"id": "U001", "name": "Alice Chen",    "dept": "Engineering",  "role": "engineer"},
    {"id": "U002", "name": "Bob Martinez",  "dept": "Finance",      "role": "analyst"},
    {"id": "U003", "name": "Sara Ahmed",    "dept": "HR",           "role": "manager"},
    {"id": "U004", "name": "James Lee",     "dept": "Engineering",  "role": "engineer"},
    {"id": "U005", "name": "Priya Patel",   "dept": "Legal",        "role": "counsel"},
    {"id": "U006", "name": "Omar Hassan",   "dept": "IT",           "role": "admin"},
    {"id": "U007", "name": "Emily Davis",   "dept": "Finance",      "role": "analyst"},
    {"id": "U008", "name": "unknown",       "dept": "UNKNOWN",      "role": "unknown"},  # threat actor
]

DEVICES = [
    {"id": "D001", "type": "laptop",  "os": "Windows 11",  "managed": True},
    {"id": "D002", "type": "laptop",  "os": "macOS 14",    "managed": True},
    {"id": "D003", "type": "mobile",  "os": "iOS 17",      "managed": True},
    {"id": "D004", "type": "tablet",  "os": "Android 14",  "managed": False},
    {"id": "D005", "type": "laptop",  "os": "Windows 10",  "managed": False},  # unmanaged
    {"id": "D006", "type": "unknown", "os": "Linux",       "managed": False},  # suspicious
]

APPLICATIONS = [
    {"name": "Salesforce",    "category": "CRM",         "risk": "low",    "allowed_roles": ["engineer", "analyst", "manager", "counsel", "admin"]},
    {"name": "GitHub",        "category": "DevTools",    "risk": "low",    "allowed_roles": ["engineer", "admin"]},
    {"name": "Workday",       "category": "HR",          "risk": "low",    "allowed_roles": ["manager", "admin", "analyst"]},
    {"name": "AWS Console",   "category": "Cloud",       "risk": "medium", "allowed_roles": ["engineer", "admin"]},
    {"name": "Slack",         "category": "Collab",      "risk": "low",    "allowed_roles": ["engineer", "analyst", "manager", "counsel", "admin"]},
    {"name": "PayrollDB",     "category": "Finance",     "risk": "high",   "allowed_roles": ["analyst", "admin"]},
    {"name": "LegalVault",    "category": "Legal",       "risk": "high",   "allowed_roles": ["counsel", "admin"]},
    {"name": "TorBrowser",   "category": "Anonymizer",  "risk": "critical","allowed_roles": []},  # always blocked
    {"name": "CryptoMiner",  "category": "Malware",     "risk": "critical","allowed_roles": []},  # always blocked
    {"name": "DropboxPersonal","category":"Storage",     "risk": "medium", "allowed_roles": ["manager"]},
]

LOCATIONS = [
    {"city": "Portland",   "country": "US",  "trusted": True},
    {"city": "New York",   "country": "US",  "trusted": True},
    {"city": "London",     "country": "UK",  "trusted": True},
    {"city": "Moscow",     "country": "RU",  "trusted": False},
    {"city": "Unknown",    "country": "??",  "trusted": False},
    {"city": "Toronto",    "country": "CA",  "trusted": True},
    {"city": "Lagos",      "country": "NG",  "trusted": False},
]

BUSINESS_HOURS = range(8, 18)  # 8am - 6pm


def generate_logs(n_events: int = 2000) -> list[dict]:
    logs = []
    start = datetime(2026, 3, 1, 0, 0, 0)

    for i in range(n_events):
        ts = start + timedelta(minutes=random.randint(0, 60 * 24 * 45))

        # ~5% anomalous sessions (threat actor / off-hours / suspicious)
        is_anomaly = random.random() < 0.05

        if is_anomaly:
            user = random.choice([USERS[7], random.choice(USERS[:7])])  # unknown or legitimate user
            device = random.choice([DEVICES[4], DEVICES[5]])  # unmanaged/unknown
            app = random.choice(APPLICATIONS[-3:])  # high risk apps
            location = random.choice([l for l in LOCATIONS if not l["trusted"]])
            hour = random.choice([0, 1, 2, 3, 22, 23])  # off hours
        else:
            user = random.choice(USERS[:7])
            device = random.choice(DEVICES[:4])
            app = random.choice(APPLICATIONS[:7])
            location = random.choice([l for l in LOCATIONS if l["trusted"]])
            hour = random.choice(list(BUSINESS_HOURS))

        ts = ts.replace(hour=hour)

        # Zero Trust policy checks
        role_allowed = user["role"] in app["allowed_roles"]
        device_managed = device["managed"]
        location_trusted = location["trusted"]
        off_hours = hour not in BUSINESS_HOURS

        # Risk scoring (0-100)
        risk_score = 0
        if not role_allowed:       risk_score += 40
        if not device_managed:     risk_score += 25
        if not location_trusted:   risk_score += 20
        if off_hours:              risk_score += 10
        if app["risk"] == "critical": risk_score += 30
        if app["risk"] == "high":     risk_score += 15
        risk_score = min(100, risk_score)

        # Policy decision
        if app["risk"] == "critical" or risk_score >= 80:
            action = "BLOCK"
        elif risk_score >= 40:
            action = "CHALLENGE"  # MFA step-up
        else:
            action = "ALLOW"

        violations = []
        if not role_allowed:    violations.append("unauthorized_app_access")
        if not device_managed:  violations.append("unmanaged_device")
        if not location_trusted: violations.append("untrusted_location")
        if off_hours:           violations.append("off_hours_access")
        if app["risk"] in ("critical", "high") and not role_allowed:
            violations.append("high_risk_app_violation")

        logs.append({
            "event_id":        f"EVT-{i+1:05d}",
            "timestamp":       ts.strftime("%Y-%m-%d %H:%M:%S"),
            "user_id":         user["id"],
            "user_name":       user["name"],
            "department":      user["dept"],
            "role":            user["role"],
            "device_id":       device["id"],
            "device_type":     device["type"],
            "device_os":       device["os"],
            "device_managed":  int(device["managed"]),
            "app_name":        app["name"],
            "app_category":    app["category"],
            "app_risk_level":  app["risk"],
            "location_city":   location["city"],
            "location_country":location["country"],
            "location_trusted":int(location["trusted"]),
            "hour":            hour,
            "off_hours":       int(off_hours),
            "role_allowed":    int(role_allowed),
            "risk_score":      risk_score,
            "action":          action,
            "violations":      json.dumps(violations),
            "is_anomaly":      int(is_anomaly),
        })

    return logs


def store_logs(logs: list[dict], db_path: str = "zero_trust.db"):
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TABLE IF EXISTS access_logs")
    conn.execute("""
        CREATE TABLE access_logs (
            event_id         TEXT PRIMARY KEY,
            timestamp        TEXT,
            user_id          TEXT,
            user_name        TEXT,
            department       TEXT,
            role             TEXT,
            device_id        TEXT,
            device_type      TEXT,
            device_os        TEXT,
            device_managed   INTEGER,
            app_name         TEXT,
            app_category     TEXT,
            app_risk_level   TEXT,
            location_city    TEXT,
            location_country TEXT,
            location_trusted INTEGER,
            hour             INTEGER,
            off_hours        INTEGER,
            role_allowed     INTEGER,
            risk_score       INTEGER,
            action           TEXT,
            violations       TEXT,
            is_anomaly       INTEGER
        )
    """)
    conn.executemany(
        "INSERT INTO access_logs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [tuple(r.values()) for r in logs]
    )
    conn.commit()
    conn.close()
    print(f"Stored {len(logs)} access log events → {db_path}")


if __name__ == "__main__":
    logs = generate_logs(2000)
    store_logs(logs)
