import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from rich.console import Console
from rich.table import Table

from shadowtrace.config import BASE_DIR
from shadowtrace.models.target import ScanResult


class ReportEngine:
    """Генератор візуалізації в консолі та експорту звітів (JSON / HTML)."""

    def __init__(self, console: Console = None):
        self.console = console or Console()

    def print_results_table(self, target: str, results: List[ScanResult]) -> None:
        """Виводить результати розвідки в кольорову таблицю Rich."""
        table = Table(
            title=f"OSINT Результати для цілі: [bold yellow]{target}[/bold yellow]",
            header_style="bold magenta",
            show_lines=True,
        )

        table.add_column("Модуль / Платформа", style="bold cyan", no_wrap=True)
        table.add_column("Статус", justify="center")
        table.add_column("HTTP Код", justify="center")
        table.add_column("Час (с)", justify="right")
        table.add_column("Дані / Посилання", style="green")

        found_count = 0

        for r in results:
            if r.status == "FOUND":
                status_formatted = "[bold green]FOUND[/bold green]"
                if r.url:
                    detail = f"[link={r.url}]{r.url}[/link]"
                else:
                    detail = r.metadata.get("summary", "Дані отримано")
                found_count += 1
            elif r.status == "BLOCKED":
                status_formatted = "[bold red]BLOCKED (WAF)[/bold red]"
                detail = "[italic]Заблоковано захистом[/italic]"
            elif r.status == "ERROR":
                status_formatted = "[bold red]ERROR[/bold red]"
                detail = f"[dim]{r.metadata.get('reason', 'Помилка з\'єднання')}[/dim]"
            else:
                status_formatted = "[dim]NOT FOUND[/dim]"
                detail = "-"

            table.add_row(
                r.site_name,
                status_formatted,
                str(r.http_code) if r.http_code else "-",
                f"{r.response_time:.2f}s",
                detail,
            )

        self.console.print(table)
        self.console.print(
            f"[bold]Підсумок:[/bold] Знайдено/Отримано [green]{found_count}[/green] з [cyan]{len(results)}[/cyan] перевірок.\n"
        )

    def export_json(self, target: str, results: List[ScanResult], output_dir: Path = None) -> Path:
        """Зберігає результати у валідований JSON-файл."""
        target_dir = output_dir or (BASE_DIR / "reports")
        target_dir.mkdir(parents=True, exist_ok=True)

        safe_target = "".join(c if c.isalnum() or c in "._-" else "_" for c in target)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = target_dir / f"scan_{safe_target}_{timestamp}.json"

        report_payload = {
            "target": target,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "total_checks": len(results),
            "found_count": sum(1 for r in results if r.status == "FOUND"),
            "results": [r.model_dump(mode="json") for r in results],
        }

        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report_payload, f, indent=2, ensure_ascii=False)

        return filename

    def export_html(self, target: str, results: List[ScanResult], output_dir: Path = None) -> Path:
        """Генерує автономний стилізований HTML-звіт для візуального перегляду."""
        target_dir = output_dir or (BASE_DIR / "reports")
        target_dir.mkdir(parents=True, exist_ok=True)

        safe_target = "".join(c if c.isalnum() or c in "._-" else "_" for c in target)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = target_dir / f"report_{safe_target}_{timestamp}.html"

        found_count = sum(1 for r in results if r.status == "FOUND")
        rows_html = []

        for r in results:
            badge_class = {
                "FOUND": "badge-found",
                "BLOCKED": "badge-blocked",
                "ERROR": "badge-error",
            }.get(r.status, "badge-notfound")

            if r.url:
                escaped_url = html.escape(r.url)
                detail_cell = f'<a href="{escaped_url}" target="_blank">{escaped_url}</a>'
            else:
                detail_cell = html.escape(str(r.metadata.get("summary", "-")))

            rows_html.append(f"""
                <tr>
                    <td><strong>{html.escape(r.site_name)}</strong></td>
                    <td><span class="badge {badge_class}">{html.escape(r.status)}</span></td>
                    <td>{r.http_code or '-'}</td>
                    <td>{r.response_time:.2f}s</td>
                    <td>{detail_cell}</td>
                </tr>
            """)

        html_content = f"""<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <title>ShadowTrace OSINT Звіт — {html.escape(target)}</title>
    <style>
        body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
        .container {{ max-width: 1100px; margin: auto; }}
        header {{ border-bottom: 1px solid #334155; padding-bottom: 1rem; margin-bottom: 2rem; }}
        h1 {{ color: #38bdf8; margin: 0 0 0.5rem 0; }}
        .meta {{ color: #94a3b8; font-size: 0.95rem; }}
        .stats {{ display: flex; gap: 1.5rem; margin-bottom: 2rem; }}
        .stat-card {{ background: #1e293b; padding: 1rem 1.5rem; border-radius: 8px; border: 1px solid #334155; }}
        .stat-val {{ font-size: 1.6rem; font-weight: bold; color: #38bdf8; }}
        table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 0.85rem 1rem; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background: #020617; color: #cbd5e1; font-weight: 600; }}
        a {{ color: #34d399; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        .badge {{ padding: 0.25rem 0.6rem; border-radius: 4px; font-size: 0.8rem; font-weight: bold; }}
        .badge-found {{ background: #065f46; color: #6ee7b7; }}
        .badge-blocked {{ background: #7f1d1d; color: #fca5a5; }}
        .badge-error {{ background: #78350f; color: #fcd34d; }}
        .badge-notfound {{ background: #334155; color: #94a3b8; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>ShadowTrace OSINT Звіт</h1>
            <div class="meta">Ціль: <strong>{html.escape(target)}</strong> | Час (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}</div>
        </header>
        <div class="stats">
            <div class="stat-card"><div>Перевірено ресурсів</div><div class="stat-val">{len(results)}</div></div>
            <div class="stat-card"><div>Знайдено збігів</div><div class="stat-val" style="color:#34d399;">{found_count}</div></div>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Ресурс / Перевірка</th>
                    <th>Статус</th>
                    <th>HTTP</th>
                    <th>Час</th>
                    <th>Результат / Посилання</th>
                </tr>
            </thead>
            <tbody>
                {"".join(rows_html)}
            </tbody>
        </table>
    </div>
</body>
</html>"""

        with open(filename, "w", encoding="utf-8") as f:
            f.write(html_content)

        return filename