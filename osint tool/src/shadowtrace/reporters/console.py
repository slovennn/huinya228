from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from shadowtrace.models.target import ScanResult
from shadowtrace.reporters.html_export import export_html
from shadowtrace.reporters.json_export import export_json

STATUS_STYLE = {
    "FOUND": "[bold green]FOUND[/bold green]",
    "BLOCKED": "[bold red]BLOCKED (WAF)[/bold red]",
    "ERROR": "[bold red]ERROR[/bold red]",
    "NOT_FOUND": "[dim]NOT FOUND[/dim]",
}


def _details(r: ScanResult) -> str:
    """Короткий опис результату для останньої колонки таблиці."""
    meta = r.metadata
    if r.category == "username":
        if r.status == "FOUND" and r.url:
            return f"[link={r.url}]{escape(r.url)}[/link]"
        return "[italic]Заблоковано захистом[/italic]" if r.status == "BLOCKED" else "-"
    if r.category == "dns":
        if "subdomains" in meta:
            subs = meta["subdomains"]
            shown = ", ".join(subs[:10]) + (f" … (+{len(subs) - 10})" if len(subs) > 10 else "")
            return escape(f"{meta['count']} піддоменів: {shown}") if subs else "-"
        return escape("; ".join(meta.get("values", []))) or meta.get("reason", "-")
    if r.category == "domain":
        return escape(str(meta.get("summary", "-")))
    if r.category == "metadata":
        if "reason" in meta:
            return escape(meta["reason"])
        gps = meta.get("gps")
        base = f"{len(meta.get('tags', {}))} EXIF-тегів"
        return base + (f", GPS: {gps['latitude']}, {gps['longitude']}" if gps else "")
    return "-"


class ReportEngine:
    """Візуалізація в консолі та експорт звітів."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def print_results_table(self, target: str, results: List[ScanResult]) -> None:
        table = Table(
            title=f"OSINT Результати для цілі: [bold yellow]{escape(target)}[/bold yellow]",
            header_style="bold magenta",
            show_lines=True,
        )
        table.add_column("Джерело", style="bold cyan", no_wrap=True)
        table.add_column("Статус", justify="center")
        table.add_column("HTTP", justify="center")
        table.add_column("Час (с)", justify="right")
        table.add_column("Деталі", style="green", overflow="fold")

        for r in results:
            table.add_row(
                r.site_name,
                STATUS_STYLE.get(r.status, r.status),
                str(r.http_code) if r.http_code else "-",
                f"{r.response_time:.2f}",
                _details(r),
            )

        found = sum(1 for r in results if r.status == "FOUND")
        self.console.print(table)
        self.console.print(
            f"[bold]Підсумок:[/bold] знайдено [green]{found}[/green] з "
            f"[cyan]{len(results)}[/cyan].\n"
        )

    def export_json(self, target: str, results: List[ScanResult], output_dir: Path = None) -> Path:
        return export_json(target, results, output_dir)

    def export_html(self, target: str, results: List[ScanResult], output_dir: Path = None) -> Path:
        return export_html(target, results, output_dir)
