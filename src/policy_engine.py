"""
Zero Trust Policy Engine

Runs SQL-based access pattern analysis to surface:
- Users with highest violation rates
- Blocked/challenged event summaries
- Off-hours access patterns
- Unmanaged device usage
- High-risk application access attempts
"""

import sqlite3
import pandas as pd

DB_PATH = "zero_trust.db"


def get_conn():
    return sqlite3.connect(DB_PATH)


def user_risk_summary() -> pd.DataFrame:
    """Per-user risk score aggregation and violation counts."""
    query = """
        SELECT
            user_name,
            department,
            role,
            COUNT(*)                                        AS total_events,
            SUM(CASE WHEN action = 'BLOCK'     THEN 1 ELSE 0 END) AS blocked,
            SUM(CASE WHEN action = 'CHALLENGE' THEN 1 ELSE 0 END) AS challenged,
            SUM(CASE WHEN action = 'ALLOW'     THEN 1 ELSE 0 END) AS allowed,
            ROUND(AVG(risk_score), 1)                       AS avg_risk_score,
            MAX(risk_score)                                 AS max_risk_score,
            SUM(off_hours)                                  AS off_hours_events,
            SUM(CASE WHEN device_managed = 0 THEN 1 ELSE 0 END) AS unmanaged_device_events,
            SUM(CASE WHEN location_trusted = 0 THEN 1 ELSE 0 END) AS untrusted_location_events
        FROM access_logs
        GROUP BY user_id, user_name, department, role
        ORDER BY avg_risk_score DESC
    """
    return pd.read_sql(query, get_conn())


def policy_violation_summary() -> pd.DataFrame:
    """Breakdown of policy violations by type."""
    query = """
        SELECT
            action,
            app_risk_level,
            COUNT(*)               AS event_count,
            ROUND(AVG(risk_score), 1) AS avg_risk_score,
            SUM(is_anomaly)        AS confirmed_anomalies
        FROM access_logs
        GROUP BY action, app_risk_level
        ORDER BY event_count DESC
    """
    return pd.read_sql(query, get_conn())


def high_risk_app_access() -> pd.DataFrame:
    """Users accessing high/critical risk apps."""
    query = """
        SELECT
            user_name,
            department,
            app_name,
            app_risk_level,
            action,
            COUNT(*)          AS attempts,
            MAX(risk_score)   AS max_risk_score,
            SUM(is_anomaly)   AS anomalies
        FROM access_logs
        WHERE app_risk_level IN ('high', 'critical')
        GROUP BY user_name, app_name, app_risk_level, action
        ORDER BY attempts DESC
    """
    return pd.read_sql(query, get_conn())


def access_by_hour() -> pd.DataFrame:
    """Access volume by hour — detect off-hours spikes."""
    query = """
        SELECT
            hour,
            COUNT(*)  AS total_events,
            SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
            SUM(off_hours) AS off_hours_count,
            ROUND(AVG(risk_score), 1) AS avg_risk
        FROM access_logs
        GROUP BY hour
        ORDER BY hour
    """
    return pd.read_sql(query, get_conn())


def untrusted_location_events() -> pd.DataFrame:
    """All access attempts from untrusted locations."""
    query = """
        SELECT
            user_name,
            department,
            location_city,
            location_country,
            app_name,
            action,
            risk_score,
            timestamp
        FROM access_logs
        WHERE location_trusted = 0
        ORDER BY risk_score DESC
        LIMIT 50
    """
    return pd.read_sql(query, get_conn())


def mttr_by_threat_type() -> pd.DataFrame:
    """
    Simulated mean detection time per violation type.
    Groups blocked events by app risk level.
    """
    query = """
        SELECT
            app_risk_level,
            COUNT(*)                        AS total_blocks,
            ROUND(AVG(risk_score), 1)       AS avg_risk_score,
            SUM(is_anomaly)                 AS true_positives,
            SUM(CASE WHEN action = 'BLOCK' AND is_anomaly = 0 THEN 1 ELSE 0 END) AS false_positives
        FROM access_logs
        WHERE action = 'BLOCK'
        GROUP BY app_risk_level
        ORDER BY total_blocks DESC
    """
    return pd.read_sql(query, get_conn())


if __name__ == "__main__":
    print("\n=== User Risk Summary ===")
    print(user_risk_summary().to_string(index=False))

    print("\n=== High Risk App Access ===")
    print(high_risk_app_access().to_string(index=False))

    print("\n=== Untrusted Location Events ===")
    print(untrusted_location_events().head(10).to_string(index=False))

    print("\n=== Block Analysis by Threat Type ===")
    print(mttr_by_threat_type().to_string(index=False))
