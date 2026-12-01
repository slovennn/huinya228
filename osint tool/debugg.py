import json
from pathlib import Path
from shadowtrace.config import BASE_DIR
from shadowtrace.models.target import SiteSignature

p1 = Path("data/sites.json").resolve()
p2 = (BASE_DIR / "data" / "sites.json").resolve()

print("1. Path('data/sites.json'):", p1, "| Існує:", p1.exists())
print("2. BASE_DIR path:         ", p2, "| Існує:", p2.exists())

target_path = p1 if p1.exists() else (p2 if p2.exists() else None)

if not target_path:
    print("\n[!] ФАЙЛ НЕ ЗНАЙДЕНО ВЗАГАЛІ. Перевірте, чи створена папка data і файл sites.json!")
else:
    try:
        with open(target_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        sites = [SiteSignature(**s) for s in data.get("sites", [])]
        print(f"\n[✓] Успішно розпарсено сайтів: {len(sites)}")
    except Exception as e:
        print(f"\n[!] ПОМИЛКА ПАРСИНГУ JSON / PYDANTIC: {type(e).__name__}: {e}")