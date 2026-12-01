import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from shadowtrace.config import REPORTS_DIR
from shadowtrace.models.target import ScanResult


def safe_name(value: str) -> str:
    """Робить рядок безпечним для імені файлу."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "target"


def build_payload(target: str, results: List[ScanResult]) -> dict:
    return {
        "target": target,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "found": sum(1 for r in results if r.status == "FOUND"),
        "results": [r.model_dump(mode="json") for r in results],
    }


def export_json(target: str, results: List[ScanResult], output_dir: Optional[Path] = None) -> Path:
    """Зберігає результати у JSON-файл (за замовчуванням у reports/)."""
    directory = Path(output_dir) if output_dir else REPORTS_DIR
    directory.mkdir(parents=True, exist_ok=True)

    category = results[0].category if results else "scan"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = directory / f"{category}_{safe_name(target)}_{stamp}.json"

    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_payload(target, results), f, indent=2, ensure_ascii=False)
    return path
