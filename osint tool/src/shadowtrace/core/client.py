import asyncio
from typing import Any, Dict, Optional, Tuple
import aiohttp
from shadowtrace.config import DEFAULT_HEADERS, DEFAULT_TIMEOUT
from shadowtrace.core.limiter import ConcurrencyLimiter
from shadowtrace.core.proxy import ProxyRotator


class AsyncHttpClient:
    """
    Високопродуктивний асинхронний HTTP-клієнт для OSINT-завдань.
    Керує пулом TCP-з'єднань, ротацією проксі, лімітами конкурентності
    та автоматичним виявленням WAF-захисту.
    """

    # Відомі текстові сигнатури Cloudflare, WAF-заглушок та антибот-капч
    WAF_SIGNATURES = [
        "cloudflare",
        "cf-chl-bypass",
        "attention required! | cloudflare",
        "access denied | www.cloudflare.com",
        "protected by cloudflare",
        "shieldsquare",
        "distil networks",
    ]

    def __init__(
        self,
        concurrency: int = 15,
        timeout: int = DEFAULT_TIMEOUT,
        proxy_rotator: Optional[ProxyRotator] = None,
        retries: int = 2,
    ):
        """
        :param concurrency: Максимальна кількість паралельних з'єднань.
        :param timeout: Загальний ліміт очікування відповіді (в секундах).
        :param proxy_rotator: Екземпляр ротатора проксі-серверів.
        :param retries: Кількість повторних спроб у разі мережевого збою або таймауту.
        """
        self.limiter = ConcurrencyLimiter(max_concurrent=concurrency)
        self.timeout = aiohttp.ClientTimeout(total=timeout, connect=timeout / 2)
        self.proxy_rotator = proxy_rotator or ProxyRotator()
        self.retries = max(0, retries)
        self._session: Optional[aiohttp.ClientSession] = None

    async def init_session(self) -> None:
        """
        Ініціалізує aiohttp.ClientSession з оптимізованим TCP-конектором:
        - вимикає строгу валідацію сертифікатів SSL (ssl=False) для опитування нестабільних сайтів;
        - кешує DNS-відповіді на 300 секунд для зниження затримок;
        - очищає закриті сокети без витоку системних ресурсів.
        """
        if not self._session or self._session.closed:
            connector = aiohttp.TCPConnector(
                ssl=False,
                ttl_dns_cache=300,
                enable_cleanup_closed=True,
            )
            self._session = aiohttp.ClientSession(
                timeout=self.timeout,
                connector=connector,
                headers=DEFAULT_HEADERS,
            )

    def is_waf_block(self, status: int, body: str) -> bool:
        """
        Аналізує HTTP-статус та тіло відповіді на маркери WAF / Captcha блокувань.
        """
        if status in (403, 429, 503):
            body_lower = body.lower()
            for sig in self.WAF_SIGNATURES:
                if sig in body_lower:
                    return True
        return False

    async def fetch(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> Tuple[int, str]:
        """
        Виконує асинхронний GET-запит із поверненням пари (HTTP status code, body text).
        Включає ротацію проксі, облік лімітера та автоматичні ретраї при збоях.
        """
        if not self._session or self._session.closed:
            await self.init_session()

        req_headers = {**DEFAULT_HEADERS, **(headers or {})}
        attempts = 0

        while attempts <= self.retries:
            attempts += 1
            proxy = self.proxy_rotator.get_proxy()

            try:
                async with self.limiter:
                    assert self._session is not None
                    async with self._session.get(
                        url,
                        headers=req_headers,
                        proxy=proxy,
                        allow_redirects=allow_redirects,
                    ) as response:
                        body = await response.text(errors="ignore")

                        # Детекція Cloudflare / WAF
                        if self.is_waf_block(response.status, body):
                            return 403, "[BLOCKED_BY_WAF]"

                        return response.status, body

            except (aiohttp.ClientError, asyncio.TimeoutError):
                # Якщо запит впав через конкретний проксі — виключаємо його
                if proxy:
                    self.proxy_rotator.mark_bad(proxy)

                # Якщо ліміт спроб вичерпано — завершуємо цикл
                if attempts > self.retries:
                    break

        return 0, ""

    async def fetch_json(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Виконує GET-запит та безпечно парсить відповідь у словник Python.
        Використовується для взаємодії з REST API (наприклад, Reddit або crt.sh).
        """
        if not self._session or self._session.closed:
            await self.init_session()

        req_headers = {**DEFAULT_HEADERS, **(headers or {})}
        proxy = self.proxy_rotator.get_proxy()

        try:
            async with self.limiter:
                assert self._session is not None
                async with self._session.get(
                    url,
                    headers=req_headers,
                    proxy=proxy,
                    allow_redirects=True,
                ) as response:
                    if response.status == 200:
                        return await response.json(content_type=None)
                    return None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
            if proxy:
                self.proxy_rotator.mark_bad(proxy)
            return None

    async def close(self) -> None:
        """
        Коректно закриває сесію та очікує завершення внутрішніх транспортів aiohttp.
        """
        if self._session and not self._session.closed:
            await self._session.close()
            await asyncio.sleep(0.25)