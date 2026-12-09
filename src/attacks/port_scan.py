import argparse
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIR / "src"))
from build_twin import build_twin_from_file  # noqa: E402
from log_schema import (  # noqa: E402
    DEFAULT_CATALOG,
    DEFAULT_GROUND_TRUTH,
    load_mitre_info as _load_mitre_info,
    make_run_id,
    parse_start,
    write_events,
    write_ground_truth,
)

# اسم الهجوم زي ما هو مكتوب بالظبط في عمود attack_name في الكاتالوج
ATTACK_NAME = "Port Scanning"

# التكنيك اللي السكريبت بينفذه فعلاً: فحص بورتات الجهاز = Network Service Discovery
# (لو بتنفذ فحص تاني زي T1595.001 مرر --technique)
DEFAULT_TECHNIQUE_ID = "T1046"

# قايمة بورتات شائعة يجرّبها المهاجم (مش محتاجين نجرّب الـ65535 كلهم)
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                993, 995, 1433, 3306, 3389, 5900, 8080]


def load_mitre_info(technique_id=DEFAULT_TECHNIQUE_ID,
                    catalog_path=DEFAULT_CATALOG,
                    attack_name=ATTACK_NAME):
    """بيانات MITRE للتكنيك من mitre_catalog.csv (مش مكتوبة بإيدينا)."""
    return _load_mitre_info(attack_name, technique_id, catalog_path)


def scan_ports(twin, target, ports=None, seed=None):
    """يحاكي محاولة المهاجم يفحص بورتات جهاز هدف.

    بيرجع قايمة بكل بورت اتفحص وهل كان مفتوح ولا لأ، بناءً على
    بيانات الـ Digital Twin نفسه (الجهاز ده مش شبكة حقيقية).
    """
    if target not in twin.nodes:
        raise ValueError(f"unknown target device '{target}'")

    ports = sorted(set(ports or COMMON_PORTS))
    node = twin.nodes[target]
    open_ports = set(node["ports"])
    service_names = {s["port"]: s["name"] for s in node["services"]}

    # seed بيخلي التجربة قابلة للإعادة: نفس الإدخال يديك نفس الأرقام العشوائية
    rng = random.Random(seed)
    results = []
    for port in ports:
        state = "open" if port in open_ports else "closed"
        # زمن رد وهمي بسيط، بورت مفتوح بيرد أبطأ شوية من بورت مقفول
        latency_ms = rng.randint(5, 15) if state == "open" else rng.randint(1, 4)
        results.append({
            "port": port,
            "state": state,
            "latency_ms": latency_ms,
            "service": service_names.get(port, "") if state == "open" else "",
        })

    return results


def run_port_scan_scenario(twin, attacker, target, ports=None, seed=None,
                           mitre_info=None, start=None):
    """ينفذ سيناريو Port Scanning كامل، ويرجع (سجل الهجوم، تفاصيل كل بورت)."""
    # لو محدش مرر بيانات MITRE، نقراها من الكاتالوج بالتكنيك الافتراضي
    mitre_info = mitre_info or load_mitre_info()

    started_at = start or datetime.now(timezone.utc)
    scan_results = scan_ports(twin, target, ports=ports, seed=seed)
    # المدة = مجموع أزمنة الرد، عشان تتطابق مع توقيت صفوف الـ log
    ended_at = started_at + timedelta(
        milliseconds=sum(r["latency_ms"] for r in scan_results)
    )

    open_ports = [r["port"] for r in scan_results if r["state"] == "open"]
    # نجح لو لقى بورت واحد مفتوح على الأقل، يعني فيه خدمة يقدر يهاجمها بعدين
    success = len(open_ports) > 0

    record = {
        "run_id": make_run_id("port_scanning", seed, attacker, target,
                              mitre_info["technique_id"]),
        "scenario": "port_scanning",
        "label": "attack",
        "attacker": attacker,
        "source": attacker,
        "target": target,
        "started_at": started_at.isoformat(),
        "ended_at": ended_at.isoformat(),
        "ports_scanned": len(scan_results),
        "open_ports_found": len(open_ports),
        "open_ports": open_ports,
        "success": success,
        "reason": "open_ports_found" if success else "no_open_ports",
        # الفحص بيكشف معلومات بس، مفيش صلاحيات اتاخدت
        "privilege_level": "none",
        "seed": seed,
        **mitre_info,
    }
    return record, scan_results


def write_scan_log(path, record, scan_results):
    """بيكتب تفاصيل كل بورت في ملف CSV، سطر لكل محاولة (بالأعمدة الموحدة).

    كل سطر ليه توقيت خاص بيه، وتشغيل نفس الـ run_id تاني بيستبدل صفوفه.
    """
    ts = datetime.fromisoformat(record["started_at"])
    events = []
    for r in scan_results:
        ts += timedelta(milliseconds=r["latency_ms"])
        events.append({
            "run_id": record["run_id"],
            "timestamp": ts.isoformat(),
            "scenario": record["scenario"],
            "label": record["label"],
            "source": record["source"],
            "target": record["target"],
            "protocol": "TCP",
            "port": r["port"],
            "service": r.get("service", ""),
            "state": r["state"],
            "latency_ms": r["latency_ms"],
            "bytes": "",
            "tactic_id": record["tactic_id"],
            "tactic": record["tactic"],
            "technique_id": record["technique_id"],
            "technique": record["technique"],
            "kill_chain_stage": record["kill_chain_stage"],
            "success": record["success"],
            "seed": record["seed"],
        })
    write_events(path, events, record["run_id"])


def main():
    parser = argparse.ArgumentParser(description="Run the Port Scanning attack scenario.")
    parser.add_argument("--target", default="fw-01", help="device id to scan (default: fw-01)")
    parser.add_argument("--attacker", default="external-attacker", help="attacker label")
    parser.add_argument("--seed", type=int, default=42, help="random seed for repeatability")
    parser.add_argument("--technique", default=DEFAULT_TECHNIQUE_ID,
                        help="MITRE technique id from the catalog (default: T1046)")
    parser.add_argument("--start", default=None,
                        help="start time ISO-8601 UTC (default: now)")
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG),
                        help="path to mitre_catalog.csv")
    parser.add_argument(
        "--out",
        default=str(PROJECT_DIR / "outputs" / "attacks" / "port_scan_log.csv"),
        help="output event log CSV path",
    )
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH),
                        help="ground truth CSV path")
    args = parser.parse_args()

    try:
        mitre_info = load_mitre_info(args.technique, args.catalog)
        twin = build_twin_from_file()
        record, scan_results = run_port_scan_scenario(
            twin, args.attacker, args.target, seed=args.seed, mitre_info=mitre_info,
            start=parse_start(args.start)
        )
        write_scan_log(args.out, record, scan_results)
        write_ground_truth(record, args.ground_truth)
    except (FileNotFoundError, ValueError, OSError) as e:
        # OSError: غالباً الملف مفتوح في Excel أو مفيش صلاحية كتابة
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Scenario: {record['scenario']}  (MITRE {record['technique_id']} - {record['technique']})")
    print(f"Tactic: {record['tactic_id']} ({record['tactic']})   Stage: {record['kill_chain_stage']}")
    print(f"Attacker: {record['attacker']}  ->  Target: {record['target']}")
    print(f"Ports scanned: {record['ports_scanned']}   Open ports found: {record['open_ports_found']}")
    print(f"Open ports: {record['open_ports']}")
    print(f"Success: {record['success']}")
    print(f"Log written to: {args.out}")
    print(f"Ground truth updated: {args.ground_truth}")

    if not record["in_lab"]:
        print(f"Note: {record['technique_id']} is not marked in_lab=TRUE in the catalog yet "
              f"(mark it in Excel once the scenario is confirmed).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())