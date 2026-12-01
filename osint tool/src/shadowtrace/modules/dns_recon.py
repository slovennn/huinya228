import asyncio
import re
import time
from typing import List, Set

import dns.asyncresolver
import dns.exception
import dns.resolver

from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.models.target import ScanResult
from shadowtrace.modules.base import BaseReconModule

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


class DnsReconModule(BaseReconModule):
    """
    Пасивна DNS-розвідка: стандартні DNS-записи домену та піддомени
    з публічних логів прозорості сертифікатів (crt.sh). Жодного брутфорсу.
    """

    CRT_URL = "https://crt.sh/?q=%25.{domain}&output=json"

    @property
    def module_name(self) -> str:
        return "dns_recon"

    @property
    def category(self) -> str:
        return "dns"

    @staticmethod
    def normalize_domain(value: str) -> str:
        domain = value.strip().lower().rstrip(".")
        for prefix in ("https://", "http://"):
            if domain.startswith(prefix):
                domain = domain[len(prefix):]
        domain = domain.split("/")[0]
        if not DOMAIN_RE.match(domain):
            raise ValueError(f"Некоректний домен: {value!r}")
        return domain

    @staticmethod
    def parse_crt_subdomains(payload, domain: str) -> List[str]:
        """Витягує унікальні піддомени з відповіді crt.sh (name_value може містити кілька рядків)."""
        found: Set[str] = set()
        for entry in payload or []:
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == domain or name.endswith("." + domain):
                    found.add(name)
        return sorted(found)

    async def _resolve(self, domain: str, rtype: str, timeout: float = 5.0) -> ScanResult:
        start = time.perf_counter()
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
        try:
            answer = await resolver.resolve(domain, rtype)
            values = sorted(r.to_text() for r in answer)
            status = "FOUND"
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            values, status = [], "NOT_FOUND"
        except (dns.exception.DNSException, OSError):
            values, status = [], "ERROR"

        return ScanResult(
            category=self.category,
            target=domain,
            site_name=f"DNS {rtype}",
            status=status,
            response_time=self.measure_time(start),
            metadata={"record_type": rtype, "values": values},
        )

    async def _crt_lookup(self, domain: str) -> ScanResult:
        start = time.perf_counter()
        payload = await self.client.fetch_json(self.CRT_URL.format(domain=domain))
        duration = self.measure_time(start)
        if payload is None:
            return ScanResult(
                category=self.category,
                target=domain,
                site_name="crt.sh",
                status="ERROR",
                response_time=duration,
                metadata={"reason": "crt.sh недоступний або повернув порожню відповідь"},
            )
        subs = self.parse_crt_subdomains(payload, domain)
        return ScanResult(
            category=self.category,
            target=domain,
            site_name="crt.sh",
            url=f"https://crt.sh/?q=%25.{domain}",
            status="FOUND" if subs else "NOT_FOUND",
            response_time=duration,
            metadata={"subdomains": subs, "count": len(subs)},
        )

    async def run(self, target: str) -> List[ScanResult]:
        domain = self.normalize_domain(target)
        tasks = [self._resolve(domain, t) for t in RECORD_TYPES] + [self._crt_lookup(domain)]
        return list(await asyncio.gather(*tasks))
