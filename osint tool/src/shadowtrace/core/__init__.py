"""
ShadowTrace Core Module.
Низькорівневе ядро мережевої взаємодії, керування сесіями та ресурсами.
"""

from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.core.limiter import ConcurrencyLimiter
from shadowtrace.core.proxy import ProxyRotator

__all__ = [
    "AsyncHttpClient",
    "ConcurrencyLimiter",
    "ProxyRotator",
]