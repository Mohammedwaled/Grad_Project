"""شكل موحد للـ logs بتاعت كل السيناريوهات (هجوم + Benign) وملف الـ Ground Truth.

كل سكريبت بيكتب في ملفين:
  1) Event log: صف لكل حدث (بورت اتفحص / طلب اتبعت / اتصال طبيعي)
  2) Ground Truth: صف واحد لكل تشغيلة (run)، فيه النتيجة النهائية
الرابط بينهم هو run_id.
"""
import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]

# مسار الكاتالوج (غيّره هنا بس لو الملف اتنقل)
DEFAULT_CATALOG = PROJECT_DIR / "attack_api_node" / "out" / "mitre_catalog.csv"
DEFAULT_GROUND_TRUTH = PROJECT_DIR / "outputs" / "ground_truth" / "ground_truth_v1.csv"

# أعمدة الـ Event log (نفسها في كل السيناريوهات، والفاضي بيتساب فاضي)
# success على مستوى الحدث = نتيجة التشغيلة كلها، والنتيجة الفعلية للحدث نفسه في state
EVENT_FIELDS = [
    "run_id", "timestamp", "scenario", "label", "source", "target",
    "protocol", "port", "service", "state", "latency_ms", "bytes",
    "tactic_id", "tactic", "technique_id", "technique", "kill_chain_stage",
    "success", "seed",
]

# أعمدة الـ Ground Truth (صف لكل تشغيلة)
GT_FIELDS = [
    "run_id", "scenario", "label", "technique_id", "tactic_id",
    "source", "target", "path", "vulnerability",
    "success", "reason", "privilege_level",
    "started_at", "ended_at", "seed", "in_lab",
]


def load_mitre_info(attack_name, technique_id, catalog_path=DEFAULT_CATALOG):
    """يقرا بيانات MITRE للتكنيك من mitre_catalog.csv حرفياً (عشان D1 يعمل join عليها)."""
    catalog_path = Path(catalog_path)
    if not catalog_path.exists():
        raise FileNotFoundError(f"MITRE catalog not found: {catalog_path}")

    # utf-8-sig عشان لو الملف محفوظ من Excel بـ BOM ما يبوّظش اسم أول عمود
    with open(catalog_path, newline="", encoding="utf-8-sig") as f:
        rows = [
            {k: (v or "").strip() for k, v in row.items()}
            for row in csv.DictReader(f)
        ]

    family = [r for r in rows if r["attack_name"] == attack_name]
    if not family:
        raise ValueError(f"attack '{attack_name}' not found in {catalog_path.name}")

    for row in family:
        if row["attack_technique"] == technique_id:
            return {
                "attack_name": row["attack_name"],
                "tactic_id": row["tactic_id"],
                "tactic": row["attack_tactic"],
                "technique_id": row["attack_technique"],
                "technique": row["technique_name"],
                "kill_chain_stage": row["kill_chain_stage"],
                # in_lab بتتعلّم TRUE يدوي في الإكسيل بعد ما التكنيك يتنفذ فعلاً
                "in_lab": row.get("in_lab", "").upper() == "TRUE",
            }

    valid = ", ".join(r["attack_technique"] for r in family)
    raise ValueError(
        f"technique '{technique_id}' is not listed under '{attack_name}' "
        f"in the catalog. Valid ids: {valid}"
    )


def make_run_id(scenario, seed, *parts):
    """معرّف ثابت للتشغيلة من مدخلاتها. نفس المدخلات = نفس الـ run_id.

    مثال: web_exploitation-external-attacker-web-01-T1190-s42
    """
    tokens = [scenario, *[str(p) for p in parts if p], f"s{seed if seed is not None else 'none'}"]
    return "-".join(tokens)


def parse_start(text):
    """يحوّل --start لتوقيت UTC، ويرجع None لو متبعتش (يعني دلوقتي)."""
    if not text:
        return None
    start = datetime.fromisoformat(text)
    return start if start.tzinfo else start.replace(tzinfo=timezone.utc)


def upsert_csv(path, fieldnames, rows, run_id):
    """يكتب rows في الملف بعد ما يشيل أي صفوف قديمة بنفس الـ run_id.

    يعني تشغيل نفس الأمر مرتين مش بيكرر الصفوف، وتشغيلة بمدخلات تانية بتتضاف.
    لو الملف القديم بأعمدة مختلفة (شكل قديم)، بيتبدل بالجديد.
    """
    path = Path(path)
    kept = []
    if path.exists():
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames == list(fieldnames):
                kept = [r for r in reader if r["run_id"] != run_id]
            else:
                print(f"Note: {path.name} had an older column layout and was replaced.",
                      file=sys.stderr)

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(kept)
        writer.writerows(rows)


def write_events(path, events, run_id):
    """يكتب أحداث تشغيلة واحدة في الـ Event log."""
    upsert_csv(path, EVENT_FIELDS, events, run_id)


def write_ground_truth(record, path=DEFAULT_GROUND_TRUTH):
    """يكتب (أو يحدّث) صف التشغيلة في ملف الـ Ground Truth ويرجعه."""
    row = {field: record.get(field, "") for field in GT_FIELDS}
    row["source"] = record.get("source") or record.get("attacker", "")
    if not row["run_id"]:
        raise ValueError("record has no run_id")
    upsert_csv(path, GT_FIELDS, [row], row["run_id"])
    return row
