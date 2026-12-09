
import json
from pathlib import Path


# ==========================================
# Load Network Configuration
# ==========================================

def load_config(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


# ==========================================
# Validate Devices
# ==========================================

def get_device(config, device_id):
    for device in config["devices"]:
        if device["id"] == device_id:
            return device

    return None


def validate_devices(config, connection):
    source = get_device(config, connection["source"])
    target = get_device(config, connection["target"])

    if source is None:
        return False, f"Source device not found: {connection['source']}"

    if target is None:
        return False, f"Target device not found: {connection['target']}"

    return True, "Devices are valid"


# ==========================================
# Validate Destination Service
# ==========================================

def validate_service(config, connection):
    target = get_device(config, connection["target"])

    for service in target["services"]:
        if (
            service["port"] == connection["port"]
            and service["protocol"] == connection["protocol"]
        ):
            return True, "Service found"

    return False, "Destination service not found"


# ==========================================
# Firewall Rule Matching
# ==========================================

def matches(rule_value, connection_value):
    return (
        str(rule_value).lower() == "any"
        or rule_value == connection_value
    )


def rule_matches(rule, connection):
    return (
        matches(rule["source"], connection["source"])
        and matches(rule["destination"], connection["target"])
        and matches(rule["port"], connection["port"])
        and matches(rule["protocol"], connection["protocol"])
    )


# ==========================================
# Evaluate Firewall
# ==========================================

def evaluate_firewall(config, connection):

    rules = sorted(
        config.get("firewall_rules", []),
        key=lambda rule: rule["priority"]
    )

    for rule in rules:

        if rule_matches(rule, connection):

            return {
                "decision": rule["action"],
                "matched_rule": rule["id"],
                "reason": "Matched firewall rule"
            }

    default_policy = config.get(
        "firewall_default_policy",
        "DENY"
    )

    return {
        "decision": default_policy,
        "matched_rule": None,
        "reason": "Default firewall policy applied"
    }


# ==========================================
# Analyze One Connection
# ==========================================

def analyze_connection(config, connection):

    valid, message = validate_devices(config, connection)

    if not valid:
        return {
            **connection,
            "status": "INVALID",
            "reason": message
        }

    valid, message = validate_service(config, connection)

    if not valid:
        return {
            **connection,
            "status": "INVALID",
            "reason": message
        }

    firewall_result = evaluate_firewall(config, connection)

    return {
        **connection,
        "status": firewall_result["decision"],
        "matched_rule": firewall_result["matched_rule"],
        "reason": firewall_result["reason"]
    }


# ==========================================
# Analyze Entire Network
# ==========================================

def analyze_network(config):

    results = []

    for connection in config["connections"]:

        result = analyze_connection(config, connection)
        results.append(result)

    allowed = sum(
        1 for item in results if item["status"] == "ALLOW"
    )

    denied = sum(
        1 for item in results if item["status"] == "DENY"
    )

    invalid = sum(
        1 for item in results if item["status"] == "INVALID"
    )

    return {
        "network_name": config["network_name"],
        "summary": {
            "total_connections": len(results),
            "allowed": allowed,
            "denied": denied,
            "invalid": invalid
        },
        "results": results
    }


# ==========================================
# Main
# ==========================================

def main():

    base_dir = Path(__file__).resolve().parents[2]

    config_path = base_dir / "config" / "network.json"
    output_path = base_dir / "outputs" / "reports" / "reachability_output.json"

    config = load_config(config_path)

    report = analyze_network(config)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("Firewall Reachability Analysis Completed")
    print("----------------------------------------")
    print("Network:", report["network_name"])
    print("Allowed:", report["summary"]["allowed"])
    print("Denied:", report["summary"]["denied"])
    print("Invalid:", report["summary"]["invalid"])
    print("Output saved to:", output_path)


if __name__ == "__main__":
    main()
