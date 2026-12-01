from itertools import cycle
from pathlib import Path
from typing import List, Optional, Set, Union


class ProxyRotator:
    """
    Керує пулом та циклічною ротацією проксі-серверів (Round-Robin).
    Забезпечує фільтрацію неробочих IP під час сканування.
    """

    def __init__(self, proxies: Optional[List[str]] = None):
        """
        :param proxies: Список проксі-адрес (наприклад, ['1.2.3.4:8080', 'socks5://5.6.7.8:1080'])
        """
        self._raw_proxies: List[str] = [
            self._normalize_proxy(p) for p in (proxies or []) if p.strip()
        ]
        self._bad_proxies: Set[str] = set()
        self._rebuild_cycle()

    @staticmethod
    def _normalize_proxy(proxy: str) -> str:
        """Приводить адресу до повноцінного URL зі схемою протоколу."""
        proxy = proxy.strip()
        if not (proxy.startswith("http://") or proxy.startswith("https://") or proxy.startswith("socks5://")):
            return f"http://{proxy}"
        return proxy

    def _rebuild_cycle(self) -> None:
        """Перебудовує ітератор itertools.cycle лише з активних (не збійних) проксі."""
        active = [p for p in self._raw_proxies if p not in self._bad_proxies]
        self._cycler = cycle(active) if active else None

    @classmethod
    def from_file(cls, filepath: Union[str, Path]) -> "ProxyRotator":
        """
        Альтернативний конструктор: завантажує проксі з текстового файлу.
        Ігнорує порожні рядки та коментарі (#).
        """
        path = Path(filepath)
        if not path.exists() or not path.is_file():
            return cls([])

        valid_proxies = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    valid_proxies.append(cleaned)

        return cls(valid_proxies)

    def get_proxy(self) -> Optional[str]:
        """Повертає наступний робочий проксі за алгоритмом Round-Robin."""
        if not self._cycler:
            return None
        try:
            return next(self._cycler)
        except StopIteration:
            return None

    def mark_bad(self, proxy: str) -> None:
        """Виключає неробочий або заблокований проксі з подальшої ротації."""
        normalized = self._normalize_proxy(proxy)
        if normalized in self._raw_proxies and normalized not in self._bad_proxies:
            self._bad_proxies.add(normalized)
            self._rebuild_cycle()

    @property
    def total_count(self) -> int:
        """Загальна початкова кількість проксі."""
        return len(self._raw_proxies)

    @property
    def active_count(self) -> int:
        """Кількість проксі, що залишилися робочими."""
        return len(self._raw_proxies) - len(self._bad_proxies)