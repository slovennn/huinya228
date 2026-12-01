from datetime import datetime
from pathlib import Path
from typing import List, Optional

from jinja2 import Environment, select_autoescape

from shadowtrace.config import REPORTS_DIR
from shadowtrace.models.target import ScanResult
from shadowtrace.reporters.json_export import safe_name

TEMPLATE = """<!doctype html>
<html lang="uk"><head><meta charset="utf-8">
<title>ShadowTrace — {{ target }}</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#111;color:#eee}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #333;padding:.5rem;text-align:left;vertical-align:top}
th{background:#1d1d1d}
.FOUND{color:#4ade80}.NOT_FOUND{color:#888}.BLOCKED,.ERROR{color:#f87171}
a{color:#60a5fa} pre{margin:0;white-space:pre-wrap}
</style></head><body>
<h1>ShadowTrace OSINT</h1>
<p>Ціль: <b>{{ target }}</b> · {{ generated }} · Знайдено: {{ found }} / {{ results|length }}</p>
<table>
<tr><th>Джерело</th><th>Статус</th><th>HTTP</th><th>Час, с</th><th>Деталі</th></tr>
{% for r in results %}
<tr>
<td>{{ r.site_name }}</td>
<td class="{{ r.status }}">{{ r.status }}</td>
<td>{{ r.http_code if r.http_code is not none else "-" }}</td>
<td>{{ "%.2f"|format(r.response_time) }}</td>
<td>{% if r.url %}<a href="{{ r.url }}" rel="noopener noreferrer">{{ r.url }}</a>{% endif %}
{% if r.category != "username" and r.metadata %}<pre>{{ r.metadata | tojson(indent=2) }}</pre>{% endif %}</td>
</tr>
{% endfor %}
</table></body></html>
"""

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))


def render_html(target: str, results: List[ScanResult]) -> str:
    return _env.from_string(TEMPLATE).render(
        target=target,
        results=results,
        found=sum(1 for r in results if r.status == "FOUND"),
        generated=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def export_html(target: str, results: List[ScanResult], output_dir: Optional[Path] = None) -> Path:
    """Генерує статичний HTML-звіт (за замовчуванням у reports/)."""
    directory = Path(output_dir) if output_dir else REPORTS_DIR
    directory.mkdir(parents=True, exist_ok=True)

    category = results[0].category if results else "scan"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = directory / f"{category}_{safe_name(target)}_{stamp}.html"
    path.write_text(render_html(target, results), encoding="utf-8")
    return path
