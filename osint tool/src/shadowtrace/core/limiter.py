import asyncio
from typing import Optional


class ConcurrencyLimiter:
    def __init__(self, max_concurrent: int = 15, delay: float = 0.0):
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._delay = max(0.0, delay)

    async def __aenter__(self):
        await self._semaphore.acquire()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        try:
            if self._delay > 0:
                await asyncio.sleep(self._delay)
        finally:
            self._semaphore.release()

    @property
    def locked(self) -> bool:
        return self._semaphore.locked()