from datetime import datetime, timezone
from typing import Any, Dict, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class ScanResult(BaseModel):
    model_config = ConfigDict(
        # Дозволяє коректно серіалізувати дату/час в ISO-8601 формат
        json_encoders={datetime: lambda v: v.isoformat()}
    )

    category: str = Field(
        ...,
        description="Тип модуля: 'username', 'dns', 'metadata' або 'domain'",
        examples=["username"]
    )
    target: str = Field(
        ...,
        description="Вхідний ідентифікатор, який перевірявся (нікнейм, домен, шлях до файлу)",
        examples=["alex_hunter"]
    )
    site_name: str = Field(
        ...,
        description="Назва джерела, сервісу або типу перевірки",
        examples=["GitHub"]
    )
    url: Optional[str] = Field(
        default=None,
        description="Пряме посилання на знайдений профіль або ресурс (якщо доступно)",
        examples=["https://github.com/alex_hunter"]
    )
    status: str = Field(
        ...,
        description="Статус знахідки: 'FOUND', 'NOT_FOUND', 'BLOCKED', 'ERROR'",
        examples=["FOUND"]
    )
    http_code: Optional[int] = Field(
        default=None,
        description="HTTP-статус відповіді від сервера (наприклад, 200, 404, 403)",
        examples=[200]
    )
    response_time: float = Field(
        default=0.0,
        ge=0.0,
        description="Тривалість запиту/обробки в секундах",
        examples=[0.42]
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Додаткові неструктуровані дані (наприклад, DNS-записи, теги EXIF, біо)",
        examples=[{"followers": 42, "location": "Kyiv, Ukraine"}]
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Точний час виконання операції у форматі UTC"
    )

class SiteSignature(BaseModel):
    """Схема валідації сайту із бази сигнатур sites.json."""
    name: str
    url_template: str
    check_type: Literal["status_code", "message"]
    error_code: int = 404
    error_message: Optional[str] = None
    category: str = "general"