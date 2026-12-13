
import json
from pathlib import Path


# ==================================
# 1. Load Network Configuration
# ==================================

def load_config():

    config_path = (
        Path(__file__).resolve().parents[2] / "config" / "network.json"
    )

    with open(config_path, "r") as file:
        return json.load(file)


# ==================================
# 2. Check Vulnerabilities
# ==================================

def check_vulnerabilities(device):

    findings = []

    for service in device.get("services", []):

        vulnerabilities = service.get(
            "vulnerabilities", []
        )

        for vuln in vulnerabilities:

            findings.append({
                "device": device["id"],
                "service": service["name"],
                "port": service["port"],
                "vulnerability": vuln["id"],
                "cvss": vuln["cvss"],
                "description": vuln.get("description", ""),
                "severity": (
                    "CRITICAL" if vuln["cvss"] >= 9
                    else "HIGH" if vuln["cvss"] >= 7
                    else "MEDIUM" if vuln["cvss"] >= 4
                    else "LOW"
                )
            })

    return findings


# ==================================
# 3. Check Exposed Services
# ==================================

def check_services(device):

    findings = []

    for service in device.get("services", []):

        findings.append({
            "device": device["id"],
            "service": service["name"],
            "port": service["port"],
            "protocol": service["protocol"],
            "criticality": device["criticality"],
            "finding": "ACTIVE_SERVICE"
        })

    return findings


# ==================================
# 4. Check Critical Assets
# ==================================

def check_critical_assets(device):

    if device["criticality"] == "critical":

        return {
            "device": device["id"],
            "finding": "CRITICAL_ASSET",
            "severity": "HIGH",
            "recommendation": (
                "Review access restrictions "
                "and network segmentation"
            )
        }

    return None


# ==================================
# 5. Analyze Entire Network
# ==================================

def analyze_network(config):

    vulnerability_findings = []
    service_findings = []
    critical_findings = []

    for device in config["devices"]:

        vulnerability_findings.extend(
            check_vulnerabilities(device)
        )

        service_findings.extend(
            check_services(device)
        )

        critical_result = check_critical_assets(
            device
        )

        if critical_result:
            critical_findings.append(
                critical_result
            )

    return {
        "network_name": config["network_name"],
        "vulnerabilities": vulnerability_findings,
        "services": service_findings,
        "critical_assets": critical_findings
    }


# ==================================
# 6. Main
# ==================================

def main():

    config = load_config()

    report = analyze_network(config)

    output_path = (
        Path(__file__).resolve().parents[2] / "outputs" / "reports" / "exposure_report.json"
    )

    with open(output_path, "w") as file:

        json.dump(report, file, indent=4)

    print("\n===== EXPOSURE CHECKER =====")

    print("Network:", report["network_name"])

    print(
        "Vulnerabilities:",
        len(report["vulnerabilities"])
    )

    print(
        "Active Services:",
        len(report["services"])
    )

    print(
        "Critical Assets:",
        len(report["critical_assets"])
    )

    print("\nReport generated successfully!")


if __name__ == "__main__":
    main()
