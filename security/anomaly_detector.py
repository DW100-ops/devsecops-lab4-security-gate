import csv
import ipaddress

BASELINE_DURATION = 4
MAX_DURATION_MULTIPLIER = 3
MAX_SECRETS = 1
INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16")
]

def is_internal(ip):
    address = ipaddress.ip_address(ip)
    return any(
        address in network
        for network in INTERNAL_NETWORKS
    )

def detect_anomalies(filename):
    alerts = []
    with open(filename, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        for row in reader:
            build_id = row["build_id"]
            duration = float(row["duration_minutes"])
            secrets = int(row["secrets_read"])
            hour = int(row["time"].split(":")[0])
            source_ip = row["source_ip"]

            if duration > BASELINE_DURATION * MAX_DURATION_MULTIPLIER:
                alerts.append({
                    "severity": "MEDIUM",
                    "message": f"Build {build_id}: Unusually long build ({duration} min > 3x baseline)"
                })
            if hour < 9 or hour >= 17:
                alerts.append({
                    "severity": "MEDIUM",
                    "message": f"Build {build_id}: Execution outside normal hours ({row['time']})"
                })
            if not is_internal(source_ip):
                alerts.append({
                    "severity": "HIGH",
                    "message": f"Build {build_id}: External source IP ({source_ip})"
                })
            if secrets > MAX_SECRETS:
                alerts.append({
                    "severity": "HIGH",
                    "message": f"Build {build_id}: Unusual secrets access ({secrets} secrets)"
                })
    return alerts

if __name__ == "__main__":
    findings = detect_anomalies("data/pipeline_events.csv")
    print("\nSECURITY ANOMALY REPORT\n")
    if not findings:
        print("No anomalies detected")
    for finding in findings:
        print(f"[{finding['severity']}] [ALERT]", finding["message"])
    print("\nTotal alerts:", len(findings))

