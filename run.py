"""Single command to generate data and launch dashboard."""
import subprocess
import sys
from src.generate_traffic import generate_logs, store_logs
from src.policy_engine import user_risk_summary, high_risk_app_access

print("=== Generating network traffic logs ===")
logs = generate_logs(2000)
store_logs(logs)

print("\n=== User Risk Summary ===")
print(user_risk_summary().to_string(index=False))

print("\n=== High Risk App Access ===")
print(high_risk_app_access().head(10).to_string(index=False))

print("\n=== Launching dashboard ===")
subprocess.run([sys.executable, "-m", "streamlit", "run", "src/dashboard.py"])
