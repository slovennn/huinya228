import asyncio
import socket
from typing import List

from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.models.target import ScanResult
from shadowtrace.modules.base import BaseReconModule


class DomainReconModule(BaseReconModule):
    """
    Модуль пасивної розвідки домену та інфраструктури (Domain/IP Recon):
    DNS-резолвінг, перевірка доступності HTTP/HTTPS, аналіз robots.txt та security.txt.
    """

    @property
    def module_name(self) -> str:
        return "domain_recon"

    @property
    def category(self) -> str:
        return "domain"

    async def _resolve_dns(self, domain: str) -> ScanResult:
        """Асинхронний DNS-запит для визначення IP-адрес хоста."""
        start_time = asyncio.get_event_loop().time()
        loop = asyncio.get_running_loop()

        try:
            addr_info = await loop.getaddrinfo(domain, None, family=socket.AF_INET)
            ips = sorted(list({item[4][0] for item in addr_info}))
            duration = self.measure_time(start_time)

            return ScanResult(
                category=self.category,
                target=domain,
                site_name="DNS A-Records",
                url=None,
                status="FOUND",
                http_code=None,
                response_time=duration,
                metadata={
                    "ips": ips,
                    "summary": f"IPv4: {', '.join(ips)}",
                },
            )
        except socket.gaierror:
            duration = self.measure_time(start_time)
            return ScanResult(
                category=self.category,
                target=domain,
                site_name="DNS A-Records",
                url=None,
                status="NOT_FOUND",
                http_code=None,
                response_time=duration,
                metadata={"summary": "Домен не резолвиться"},
            )

    async def _check_web_endpoint(self, domain: str, path: str, label: str) -> ScanResult:
        """Перевіряє публічні мета-файли домену (robots.txt, security.txt, sitemap.xml)."""
        url = f"https://{domain}{path}"
        start_time = asyncio.get_event_loop().time()

        status_code, body = await self.client.fetch(url)
        duration = self.measure_time(start_time)

        if status_code == 200 and len(body.strip()) > 0 and "<html" not in body.lower()[:200]:
            return ScanResult(
                category=self.category,
                target=domain,
                site_name=label,
                url=url,
                status="FOUND",
                http_code=status_code,
                response_time=duration,
                metadata={
                    "length_bytes": len(body),
                    "summary": f"Знайдено ({len(body)} байт)",
                },
            )

        return ScanResult(
            category=self.category,
            target=domain,
            site_name=label,
            url=None,
            status="NOT_FOUND" if status_code in (404, 200) else "ERROR",
            http_code=status_code,
            response_time=duration,
            metadata={"summary": "Відсутній"},
        )

    async def run(self, target: str) -> List[ScanResult]:
        """Виконує комплексний пасивний аудит домену."""
        clean_domain = target.replace("https://", "").replace("http://", "").split("/")[0].strip()

        tasks = [
            self._resolve_dns(clean_domain),
            self._check_web_endpoint(clean_domain, "/robots.txt", "Robots.txt"),
            self._check_web_endpoint(clean_domain, "/.well-known/security.txt", "Security.txt"),
            self._check_web_endpoint(clean_domain, "/sitemap.xml", "Sitemap.xml"),
        ]

        return await asyncio.gather(*tasks)