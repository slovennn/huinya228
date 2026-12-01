import asyncio
import json
import time
from pathlib import Path
from typing import List, Optional

from shadowtrace.config import DEFAULT_SITES_FILE
from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.models.target import ScanResult, SiteSignature
from shadowtrace.modules.base import BaseReconModule


class UsernameReconModule(BaseReconModule):
    """
    Модуль масової перевірки присутності нікнейма (Username Reconnaissance)
    на базі сигнатурної бази data/sites.json.
    """

    def __init__(
        self,
        client: AsyncHttpClient,
        signatures_path: Optional[Path] = None,
    ):
        super().__init__(client)
        candidate = Path(signatures_path) if signatures_path else Path("data/sites.json")
        if not candidate.exists():
            candidate = DEFAULT_SITES_FILE

        self.signatures_path = candidate
        self.sites: List[SiteSignature] = self._load_signatures()

    @property
    def module_name(self) -> str:
        return "username_recon"

    @property
    def category(self) -> str:
        return "username"

    def _load_signatures(self) -> List[SiteSignature]:
        """Зчитує та валідує базу платформ через Pydantic."""
        if not self.signatures_path.exists():
            return []

        with open(self.signatures_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        return [SiteSignature(**item) for item in data.get("sites", [])]

    @staticmethod
    def is_profile_found(site: SiteSignature, status_code: int, body: str) -> bool:
        """Визначає, чи існує профіль, за типом перевірки з сигнатури сайту."""
        if site.check_type == "status_code":
            # Профіль існує, якщо сервер відповів успіхом і не віддав «код помилки» сайту.
            return status_code == 200 and status_code != site.error_code
        # check_type == "message": сайт віддає 200, а відсутність профілю видно за маркером
        if status_code != 200:
            return False
        if site.error_message:
            return site.error_message not in body
        return True

    async def _probe_single_site(self, target: str, site: SiteSignature) -> ScanResult:
        """Перевіряє наявність акаунта на одному конкретному сервісі."""
        url = site.url_template.format(target)
        start_time = time.perf_counter()

        status_code, body = await self.client.fetch(url)
        duration = self.measure_time(start_time)
        meta = {"platform_category": site.category}

        if body == "[BLOCKED_BY_WAF]":
            return ScanResult(
                category=self.category,
                target=target,
                site_name=site.name,
                url=None,
                status="BLOCKED",
                http_code=status_code,
                response_time=duration,
                metadata={**meta, "reason": "WAF_BLOCK"},
            )

        if status_code == 0:
            return ScanResult(
                category=self.category,
                target=target,
                site_name=site.name,
                url=None,
                status="ERROR",
                http_code=0,
                response_time=duration,
                metadata={**meta, "reason": "NETWORK_UNREACHABLE"},
            )

        is_found = self.is_profile_found(site, status_code, body)

        return ScanResult(
            category=self.category,
            target=target,
            site_name=site.name,
            url=url if is_found else None,
            status="FOUND" if is_found else "NOT_FOUND",
            http_code=status_code,
            response_time=duration,
            metadata={**meta, "check_type": site.check_type, "length_bytes": len(body)},
        )

    async def run(self, target: str) -> List[ScanResult]:
        """Паралельно перевіряє всі платформи з бази даних."""
        if not self.sites:
            return []
        tasks = [self._probe_single_site(target, site) for site in self.sites]
        return list(await asyncio.gather(*tasks))
