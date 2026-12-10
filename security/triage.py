import json

def calculate_priority(finding):
    score = 0
    # Severity
    if finding["cvss"] >= 9.0:
        score += 30
    elif finding["cvss"] >= 7.0:
        score += 20
    elif finding["cvss"] >= 4.0:
        score += 10
    # Exploitation likelihood
    if finding["kev"]:
        score += 25
    if finding["epss"] >= 0.70:
        score += 15
    elif finding["epss"] >= 0.40:
        score += 10
    # Reachability
    if finding["reachable"]:
        score += 10
    # Exposure
    if finding["internet_facing"]:
        score += 10
    # Sensitive data
    if finding["sensitive_data"]:
        score += 10
    # Remediation availability
    if finding["fix_available"]:
        score += 5
    return score

def classify(score):
    if score >= 75:
        return "CRITICAL"
    elif score >= 55:
        return "HIGH"
    elif score >= 35:
        return "MEDIUM"
    return "LOW"

with open("data/findings.json") as file:
    findings = json.load(file)

results = []
for finding in findings:
    score = calculate_priority(finding)
    results.append({
        "id": finding["id"],
        "package": finding["package"],
        "score": score,
        "priority": classify(score)
    })

results.sort(
    key=lambda x: x["score"],
    reverse=True
)

print("\nVULNERABILITY PRIORITIZATION\n")
for result in results:
    print(
        result["id"],
        "|",
        result["package"],
        "|",
        result["priority"],
        "| Score:",
        result["score"]
    )
