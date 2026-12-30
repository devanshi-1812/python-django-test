import json
from collections import Counter
from cvss import CVSS3, CVSS4

REPORT = "../sca-reports/osv-report.json"

with open(REPORT, encoding="utf-8") as f:
    data = json.load(f)

unique = {}

for result in data.get("results", []):
    for package in result.get("packages", []):
        name = package["package"]["name"]

        for vuln in package.get("vulnerabilities", []):
            key = (name, vuln["id"])

            if key in unique:
                continue

            unique[key] = vuln

severity_counts = Counter()
package_counts = Counter()

for (package, vuln_id), vuln in unique.items():
    package_counts[package] += 1

    vectors = vuln.get("severity", [])
    scores = []

    for item in vectors:
        vector = item.get("score", "")
        try:
            if item.get("type") == "CVSS_V3":
                scores.append(CVSS3(vector).scores()[0])
            elif item.get("type") == "CVSS_V4":
                scores.append(CVSS4(vector).scores()[0])
        except Exception:
            pass

    if scores:
        score = max(scores)
        if score >= 9.0:
            severity = "CRITICAL"
        elif score >= 7.0:
            severity = "HIGH"
        elif score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"
    else:
        severity = vuln.get(
            "database_specific", {}
        ).get("severity", "UNCLASSIFIED")

    severity_counts[severity] += 1

print("Unique package-vulnerability pairs:", len(unique))

print("\nPackage distribution:")
for package, count in package_counts.items():
    print(f"{package}: {count}")

print("\nSeverity distribution:")
for severity, count in severity_counts.items():
    print(f"{severity}: {count}")

