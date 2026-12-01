import argparse
import asyncio
import sys
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.core.proxy import ProxyRotator
from shadowtrace.models.target import ScanResult
from shadowtrace.modules.base import BaseReconModule
from shadowtrace.reporters.console import ReportEngine

MODES = {
    "user": "Username Reconnaissance",
    "domain": "Domain Infrastructure Recon",
    "dns": "DNS & Subdomains (crt.sh)",
    "metadata": "Image Metadata (EXIF/GPS)",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadowtrace",
        description="ShadowTrace: Модульний асинхронний OSINT-інструмент розвідки.",
        epilog="Приклади: shadowtrace -u torvalds --html  |  shadowtrace -d github.com",
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-u", "--user", help="Нікнейм для пошуку по платформах.")
    group.add_argument("-d", "--domain", help="Домен: DNS A-записи, robots/security/sitemap.")
    group.add_argument("--dns", help="Домен: DNS-записи та піддомени з crt.sh.")
    group.add_argument("-m", "--metadata", help="Шлях до зображення для аналізу EXIF/GPS.")

    parser.add_argument("-c", "--concurrency", type=int, default=10, help="Одночасні з'єднання.")
    parser.add_argument("-t", "--timeout", type=int, default=8, help="Таймаут запиту, с.")
    parser.add_argument("-p", "--proxy-file", type=Path, help="Файл зі списком проксі.")
    parser.add_argument("-o", "--output-dir", type=Path, help="Каталог для звітів.")
    parser.add_argument("--html", action="store_true", help="Додатково зберегти HTML-звіт.")
    parser.add_argument("--no-json", action="store_true", help="Не зберігати JSON-звіт.")
    return parser


def select_mode(args: argparse.Namespace) -> tuple:
    """Повертає (режим, ціль) за переданими аргументами."""
    for mode in MODES:
        value = getattr(args, mode)
        if value:
            return mode, value
    raise ValueError("Не вказано ціль")


def build_module(mode: str, client: AsyncHttpClient) -> BaseReconModule:
    # Імпорти всередині: кожен режим тягне лише свої залежності.
    if mode == "user":
        from shadowtrace.modules.username import UsernameReconModule

        return UsernameReconModule(client)
    if mode == "domain":
        from shadowtrace.modules.domain import DomainReconModule

        return DomainReconModule(client)
    if mode == "dns":
        from shadowtrace.modules.dns_recon import DnsReconModule

        return DnsReconModule(client)
    from shadowtrace.modules.metadata import MetadataReconModule

    return MetadataReconModule(client)


async def run_cli(args: argparse.Namespace) -> int:
    """Головний цикл виконання розвідувального сценарію."""
    console = Console()
    reporter = ReportEngine(console=console)
    mode, target = select_mode(args)

    console.print("\n[bold cyan]─── ShadowTrace OSINT Reconnaissance Framework ───[/bold cyan]")
    console.print(f"[*] Режим: [bold magenta]{MODES[mode]}[/bold magenta]")
    console.print(f"[*] Ціль: [bold yellow]{target}[/bold yellow]")

    rotator: Optional[ProxyRotator] = None
    if args.proxy_file:
        rotator = ProxyRotator.from_file(args.proxy_file)
        if rotator.total_count == 0:
            console.print(f"[bold red][!] Проксі не знайдено у файлі {args.proxy_file}[/bold red]")
            return 1
        console.print(f"[*] Проксі: [green]{rotator.total_count}[/green]")
    console.print(
        f"[*] Конкурентність: [green]{args.concurrency}[/green] | "
        f"Таймаут: [green]{args.timeout}s[/green]\n"
    )

    client = AsyncHttpClient(
        concurrency=args.concurrency, timeout=args.timeout, proxy_rotator=rotator
    )
    await client.init_session()

    try:
        module = build_module(mode, client)
        if mode == "user" and not getattr(module, "sites", None):
            console.print("[bold red][!] Сигнатурна база data/sites.json порожня або відсутня.[/bold red]")
            return 1

        try:
            with console.status("[bold green]Виконую розвідку...[/bold green]", spinner="dots"):
                results: List[ScanResult] = await module.run(target)
        except ValueError as exc:
            console.print(f"[bold red][!] {exc}[/bold red]")
            return 2

        reporter.print_results_table(target, results)

        if not args.no_json:
            path = reporter.export_json(target, results, args.output_dir)
            console.print(f"[bold green][✓] JSON-звіт:[/bold green] [cyan]{path}[/cyan]")
        if args.html:
            path = reporter.export_html(target, results, args.output_dir)
            console.print(f"[bold green][✓] HTML-звіт:[/bold green] [cyan]{path}[/cyan]")
        console.print()
        return 0
    finally:
        await client.close()


def main() -> None:
    args = build_parser().parse_args()
    sys.exit(asyncio.run(run_cli(args)))


# Аліас для консольного входу (pyproject.toml)
app = main

if __name__ == "__main__":
    main()
