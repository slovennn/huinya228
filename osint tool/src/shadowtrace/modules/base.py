from abc import ABC, abstractmethod
import time
from typing import List
from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.models.target import ScanResult


class BaseReconModule(ABC):
    """
    Абстрактний базовий клас для всіх розвідувальних модулів ShadowTrace.
    """

    def __init__(self, client: AsyncHttpClient):
        self.client = client

    @property
    @abstractmethod
    def module_name(self) -> str:
        """Унікальна назва модуля."""
        pass

    @property
    @abstractmethod
    def category(self) -> str:
        """Категорія результату (наприклад, 'username', 'dns')."""
        pass

    @abstractmethod
    async def run(self, target: str) -> List[ScanResult]:
        """Основний асинхронний метод виконання сканування."""
        pass

    @staticmethod
    def measure_time(start_time: float) -> float:
        """Обчислює тривалість операції в секундах."""
        return round(time.perf_counter() - start_time, 4)