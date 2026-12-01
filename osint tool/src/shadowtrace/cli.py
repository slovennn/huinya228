import argparse
import asyncio
import sys
from pathlib import Path

from rich.console import Console

from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.core.reporter import ReportEngine
from shadowtrace.modules.domain import DomainReconModule
from shadowtrace.modules.username import UsernameReconModule


def parse_arguments() -> argparse.Namespace:
    """Конфігурація та парсинг аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="shadowtrace",
        description="ShadowTrace: Модульний асинхронний OSINT-інструмент розвідки.",
        epilog="Приклади: shadowtrace -u torvalds --html  |  shadowtrace -d github.com",
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-u", "--user",
        type=str,
        help="Цільовий нікнейм для пошуку по соціальних платформах.",
    )
    target_group.add_argument(
        "-d", "--domain",
        type=str,
        help="Цільовий домен для пасивної інфраструктурної розвідки (DNS/файли).",
    )

    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=10,
        help="Максимальна кількість одночасних з'єднань (за замовчуванням: 10).",
    )

    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=8,
        help="Таймаут відповіді одного запиту в секундах (за замовчуванням: 8).",
    )

    parser.add_argument(
        "--html",
        action="store_true",
        help="Згенерувати додатковий візуальний HTML-звіт.",
    )

    parser.add_argument(
        "--no-json",
        action="store_true",
        help="Вимкнути автоматичне збереження результатів у JSON.",
    )

    return parser.parse_args()


async def run_cli(args: argparse.Namespace) -> int:
    """Головний цикл виконання розвідувального сценарію."""
    console = Console()
    reporter = ReportEngine(console=console)

    target = args.user if args.user else args.domain
    mode_label = "Username Reconnaissance" if args.user else "Domain Infrastructure Recon"

    console.print(
        "\n[bold cyan]─── ShadowTrace OSINT Reconnaissance Framework ───[/bold cyan]"
    )
    console.print(f"[*] Режим: [bold magenta]{mode_label}[/bold magenta]")
    console.print(f"[*] Ціль: [bold yellow]{target}[/bold yellow]")
    console.print(f"[*] Потік конкурентності: [green]{args.concurrency}[/green] | Таймаут: [green]{args.timeout}s[/green]\n")

    client = AsyncHttpClient(
        concurrency=args.concurrency,
        timeout=args.timeout,
    )
    await client.init_session()

    try:
        if args.user:
            module = UsernameReconModule(client)
            if not module.sites:
                console.print("[bold red][!] Помилка: Сигнатурна база data/sites.json порожня або відсутня.[/bold red]")
                return 1
            status_msg = f"[bold green]Сканування {len(module.sites)} платформ для '{target}'...[/bold green]"
        else:
            module = DomainReconModule(client)
            status_msg = f"[bold green]Аудит інфраструктури домену '{target}'...[/bold green]"

        with console.status(status_msg, spinner="dots"):
            results = await module.run(target)

        reporter.print_results_table(target, results)

        if not args.no_json:
            json_path = reporter.export_json(target, results)
            console.print(f"[bold green][✓] JSON-звіт збережено:[/bold green] [cyan]{json_path}[/cyan]")

        if args.html:
            html_path = reporter.export_html(target, results)
            console.print(f"[bold green][✓] HTML-звіт збережено:[/bold green] [cyan]{html_path}[/cyan]")

        console.print()
        return 0

    finally:
        await client.close()


def main():
    args = parse_arguments()
    exit_code = asyncio.run(run_cli(args))
    sys.exit(exit_code)


# Аліас для консольного входу (pyproject.toml / setup.py)
app = main

if __name__ == "__main__":
    main()