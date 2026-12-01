import asyncio
from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.modules.username import UsernameReconModule


async def main():
    target_username = "user"  # або введіть будь-який інший нікнейм
    print(f"[*] Запуск розвідки нікнейму: '{target_username}' за всіма сигнатурами...")

    client = AsyncHttpClient(concurrency=10, timeout=8)
    await client.init_session()

    module = UsernameReconModule(client)
    print(f"[*] Завантажено сигнатур із бази: {len(module.sites)}")

    results = await module.run(target_username)

    found_count = 0
    print("\n--- Результати розвідки ---")
    for r in results:
        if r.status == "FOUND":
            found_count += 1
            print(f"[+] [{r.site_name}] ЗНАЙДЕНО ({r.response_time}s): {r.url}")
        elif r.status == "BLOCKED":
            print(f"[!] [{r.site_name}] ЗАБЛОКОВАНО WAF")
        elif r.status == "ERROR":
            print(f"[-] [{r.site_name}] Мережева помилка")

    print(f"\n[✓] Завершено! Знайдено профілів: {found_count}/{len(results)}")
    await client.close()
    for r in results:
        print(f"[{r.status}] {r.site_name} | Код: {r.http_code}")


if __name__ == "__main__":
    asyncio.run(main())