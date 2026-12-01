import asyncio
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from PIL import ExifTags, Image

from shadowtrace.models.target import ScanResult
from shadowtrace.modules.base import BaseReconModule


def _to_degrees(value, ref: str) -> Optional[float]:
    """Перетворює GPS (градуси, хвилини, секунди) у десяткові градуси."""
    try:
        d, m, s = (float(x) for x in value)
    except (TypeError, ValueError):
        return None
    result = d + m / 60 + s / 3600
    return -result if ref in ("S", "W") else result


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, (int, float, str, bool)) or value is None:
        return value
    if isinstance(value, (tuple, list)):
        return [_jsonable(v) for v in value]
    return str(value)


def extract_exif(path: Path) -> Dict[str, Any]:
    """Читає EXIF із зображення; повертає словник тегів і, за наявності, координати GPS."""
    with Image.open(path) as img:
        exif = img.getexif()
        tags = {ExifTags.TAGS.get(k, str(k)): _jsonable(v) for k, v in exif.items()}
        gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo) if exif else {}
        info: Dict[str, Any] = {"format": img.format, "size": list(img.size), "tags": tags}

    gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in (gps_ifd or {}).items()}
    if "GPSLatitude" in gps and "GPSLongitude" in gps:
        lat = _to_degrees(gps["GPSLatitude"], gps.get("GPSLatitudeRef", "N"))
        lon = _to_degrees(gps["GPSLongitude"], gps.get("GPSLongitudeRef", "E"))
        if lat is not None and lon is not None:
            info["gps"] = {"latitude": round(lat, 6), "longitude": round(lon, 6)}
    return info


class MetadataReconModule(BaseReconModule):
    """Локальне вилучення метаданих (EXIF/GPS) із зображень. Мережа не використовується."""

    @property
    def module_name(self) -> str:
        return "metadata_recon"

    @property
    def category(self) -> str:
        return "metadata"

    async def run(self, target: str) -> List[ScanResult]:
        path = Path(target)
        start = time.perf_counter()

        if not path.is_file():
            return [self._result(target, "ERROR", start, {"reason": "Файл не знайдено"})]
        try:
            info = await asyncio.to_thread(extract_exif, path)
        except Exception as exc:  # непідтримуваний/пошкоджений файл
            return [self._result(target, "ERROR", start, {"reason": f"{type(exc).__name__}: {exc}"})]

        status = "FOUND" if info["tags"] or "gps" in info else "NOT_FOUND"
        return [self._result(target, status, start, info)]

    def _result(self, target: str, status: str, start: float, meta: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            category=self.category,
            target=target,
            site_name="EXIF",
            status=status,
            response_time=self.measure_time(start),
            metadata=meta,
        )
