import json
from collections import Counter
from pathlib import Path


# ==========================================
# Asset Type Importance Scores
# ==========================================

TYPE_SCORES = {
    "database": 95,
    "firewall": 95,
    "router": 90,
    "switch": 80,
    "application_server": 85,
    "web_server": 80,
    "server": 75,
    "workstation": 45,
}


# ==========================================
# Service Importance Scores
# ==========================================

SERVICE_SCORES = {
    "mysql": 90,
    "postgresql": 90,
    "mongodb": 90,
    "https": 75,
    "http": 65,
    "ssh": 70,
    "dns": 75,
    "rdp": 65,
}


# ==========================================
# Existing Criticality Mapping
# ==========================================

DECLARED_CRITICALITY = {
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 100,
}


# ==========================================
# Scoring Weights
# ==========================================

WEIGHTS = {
    "type": 0.50,
    "services": 0.20,
    "dependency": 0.20,
    "declared": 0.10,
}


# ==========================================
# Dependency Score
# ==========================================

def get_dependency_score(connection_count):

    if connection_count == 0:
        return 40

    elif connection_count == 1:
        return 60

    elif connection_count == 2:
        return 75

    elif connection_count == 3:
        return 85

    else:
        return 100


# ==========================================
# Criticality Classification
# ==========================================

def classify_criticality(score):

    if score >= 85:
        return "Critical"

    elif score >= 70:
        return "High"

    elif score >= 50:
        return "Medium"

    elif score >= 30:
        return "Low"

    else:
        return "Very Low"


# ==========================================
# Asset Criticality Calculator
# ==========================================

def calculate_asset_criticality(network_config):

    devices = network_config.get("devices", [])
    connections = network_config.get("connections", [])

    # Count connections for each device
    connection_counts = Counter()

    for connection in connections:

        source = connection.get("source")
        target = connection.get("target")

        if source:
            connection_counts[source] += 1

        if target:
            connection_counts[target] += 1

    results = []

    # Analyze each device
    for device in devices:

        asset_id = device.get("id", "unknown")
        asset_type = device.get("type", "unknown")

        # 1. Asset Type Score
        type_score = TYPE_SCORES.get(asset_type, 50)

        # 2. Service Score
        services = device.get("services", [])

        if services:

            service_scores = []

            for service in services:

                service_name = service.get("name", "").lower()

                score = SERVICE_SCORES.get(
                    service_name, 60
                )

                service_scores.append(score)

            service_score = sum(service_scores) / len(service_scores)

        else:
            service_score = 40

        # 3. Network Dependency Score
        dependency_count = connection_counts[asset_id]

        dependency_score = get_dependency_score(
            dependency_count
        )

        # 4. Existing Criticality Score
        declared_level = device.get(
            "criticality", "medium"
        ).lower()

        declared_score = DECLARED_CRITICALITY.get(
            declared_level, 50
        )

        # 5. Calculate Final Score
        final_score = (
            type_score * WEIGHTS["type"]
            + service_score * WEIGHTS["services"]
            + dependency_score * WEIGHTS["dependency"]
            + declared_score * WEIGHTS["declared"]
        )

        final_score = round(final_score, 2)

        # 6. Classification
        criticality_level = classify_criticality(
            final_score
        )

        # 7. Store Result
        asset_result = {
            "asset_id": asset_id,
            "asset_type": asset_type,
            "criticality_score": final_score,
            "criticality_level": criticality_level,
            "factors": {
                "type_score": type_score,
                "service_score": round(service_score, 2),
                "dependency_score": dependency_score,
                "dependency_count": dependency_count,
                "declared_criticality": declared_level,
                "declared_score": declared_score
            }
        }

        results.append(asset_result)

    # Sort assets from highest to lowest criticality
    results.sort(
        key=lambda asset: asset["criticality_score"],
        reverse=True
    )

    return results


# ==========================================
# Main Program
# ==========================================

def main():

    config_path = Path(__file__).resolve().parents[2] / "config" / "network.json"

    # Check if configuration file exists
    if not config_path.exists():

        print("Error: network.json was not found.")
        return

    # Load Network Configuration
    try:

        with open(config_path, "r", encoding="utf-8") as file:
            network_config = json.load(file)

    except json.JSONDecodeError as error:

        print(f"Invalid JSON configuration: {error}")
        return

    # Calculate Criticality
    results = calculate_asset_criticality(
        network_config
    )

    # Display Report
    print("\n" + "=" * 50)
    print("       ASSET CRITICALITY REPORT")
    print("=" * 50)

    print(f"Network: {network_config.get('network_name', 'Unknown')}")
    print(f"Total Assets: {len(results)}")

    print("-" * 50)

    for asset in results:

        print(f"\nAsset ID: {asset['asset_id']}")
        print(f"Type: {asset['asset_type']}")
        print(f"Score: {asset['criticality_score']}/100")
        print(f"Level: {asset['criticality_level']}")

        print("\nScoring Factors:")

        for factor, value in asset["factors"].items():

            print(f"  {factor}: {value}")

        print("-" * 50)

    # Save Report to JSON
    output_path = Path(__file__).resolve().parents[2] / "outputs" / "reports" / "asset_criticality_report.json"

    with open(output_path, "w", encoding="utf-8") as file:

        json.dump(
            {
                "network_name": network_config.get(
                    "network_name", "Unknown"
                ),
                "assets": results
            },
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nReport saved successfully!")
    print(f"Output file: {output_path}")


# ==========================================
# Run Program
# ==========================================

if __name__ == "__main__":
    main()