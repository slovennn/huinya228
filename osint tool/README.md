# ShadowTrace OSINT Framework

Модульний асинхронний інструмент на Python для **пасивного** збору даних із відкритих джерел (OSINT).

## Можливості
- **Username Recon** — паралельна перевірка нікнейма на платформах із `data/sites.json`, детекція WAF.
- **Domain Recon** — DNS A-записи, `robots.txt`, `security.txt`, `sitemap.xml`.
- **DNS Recon** — DNS-записи (A, AAAA, MX, NS, TXT, CNAME) і піддомени з логів прозорості сертифікатів (crt.sh).
- **Metadata Recon** — EXIF/GPS із локальних зображень.
- **Звітність** — таблиця в консолі (Rich), експорт у JSON і HTML.
- Проксі-ротація (`-p proxies.txt`), ліміт конкурентності, ретраї.

## Встановлення
```bash
python -m venv venv
venv\Scripts\activate        # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
pip install -e .
```
Потрібен Python 3.10+.

## Використання
```bash
shadowtrace -u torvalds --html          # нікнейм
shadowtrace -d github.com               # DNS A + robots/security/sitemap
shadowtrace --dns example.com           # DNS-записи + піддомени (crt.sh)
shadowtrace -m photo.jpg                # EXIF/GPS
python -m shadowtrace -u torvalds -p proxies.txt -o out/
```
Опції: `-c` конкурентність, `-t` таймаут, `-p` файл проксі, `-o` каталог звітів, `--html`, `--no-json`.
Звіти зберігаються в `reports/` (JSON, за бажанням HTML).

## Додавання платформи
Додайте запис у `data/sites.json`:
```json
{"name": "Site", "url_template": "https://site.com/{}", "check_type": "status_code",
 "error_code": 404, "category": "social"}
```
`check_type`: `status_code` (профіль є, якщо 200) або `message` (200, але у тілі немає `error_message`).

## Тести та стиль
```bash
pip install -e .[test]
pytest
black --check . && flake8 src tests
```

## Відповідальне використання
Інструмент робить лише публічні запити до відкритих сервісів. Використовуйте його законно та
з повагою до правил платформ і приватності людей.
