from pathlib import Path

# --- 1. Динамічне обчислення шляхів проєкту ---
# Шлях до кореня проєкту (піднімаємося на 3 рівні вгору від config.py: config.py -> shadowtrace -> src -> root)
BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent

# Каталог із статичними даними та сигнатурами
DATA_DIR: Path = Path(BASE_DIR / "data")

# Дефолтний шлях до бази сайтів для перевірки нікнеймів
DEFAULT_SITES_FILE: Path = Path(DATA_DIR / "sites.json")

# Каталог для збереження згенерованих звітів за замовчуванням
REPORTS_DIR: Path = Path(BASE_DIR / "reports")

# --- 2. Мережеві параметри (Networking) ---
# Таймаут на повне виконання HTTP-запиту в секундах
DEFAULT_TIMEOUT: int = 7

# Таймаут виключно на встановлення TCP-з'єднання
CONNECT_TIMEOUT: float = 3.5

# Максимальна кількість одночасних асинхронних з'єднань (захист від DDoS/банів)
DEFAULT_CONCURRENCY: int = 15

# Кількість повторних спроб (retries) у разі тимчасового мережевого збою
DEFAULT_RETRIES: int = 2


# --- 3. HTTP-заголовки (Імітація реального браузера) ---
DEFAULT_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": DEFAULT_USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,uk;q=0.8",
    "Sec-Ch-Ua": '"Not-A.Brand";v="99", "Chromium";v="124"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
}