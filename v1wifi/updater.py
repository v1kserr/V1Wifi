"""Проверка обновлений V1Wifi через GitHub Releases API и raw-версию репозитория."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

from v1wifi import __version__
from v1wifi.core import PROJECT_ROOT, load_config
from v1wifi.i18n import pick

GITHUB_REPO = "v1kserr/V1Wifi"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RAW_INIT_URL = f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/v1wifi/__init__.py"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
CACHE_TTL_SECONDS = 6 * 3600

VERSION_RE = re.compile(r'__version__\s*=\s*["\']([^"\']+)["\']')


@dataclass(frozen=True)
class UpdateStatus:
    """Результат проверки наличия новой версии программы."""

    current_version: str
    latest_version: str
    update_available: bool
    source: str
    release_url: str
    checked_ok: bool
    message: str


def parse_semver(ver: str) -> tuple[int, ...]:
    """Преобразует строку версии ('v2.1.0' -> (2, 1, 0)) для корректного сравнения."""
    cleaned = ver.strip().lstrip("vV")
    nums = [int(part) for part in re.findall(r"\d+", cleaned)]
    return tuple(nums) if nums else (0,)


def _cache_file_path() -> Path:
    """Возвращает путь к JSON-файлу локального кеша проверки обновлений."""
    cfg = load_config()
    reports_dir = Path(str(cfg.get("reports_dir", "reports")))
    if not reports_dir.is_absolute():
        reports_dir = PROJECT_ROOT / reports_dir
    return reports_dir / "update_cache.json"


def _read_cache() -> UpdateStatus | None:
    """Читает кешированный статус обновлений, если не истёк TTL и совпадает версия."""
    cache_path = _cache_file_path()
    if not cache_path.is_file():
        return None
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        # Инвалидируем кеш при истечении TTL или после обновления текущей версии пакета.
        if time.time() - float(raw.get("cached_at", 0)) > CACHE_TTL_SECONDS:
            return None
        if raw.get("current_version") != __version__:
            return None
        return UpdateStatus(
            current_version=str(raw["current_version"]),
            latest_version=str(raw["latest_version"]),
            update_available=bool(raw["update_available"]),
            source=str(raw["source"]),
            release_url=str(raw["release_url"]),
            checked_ok=bool(raw["checked_ok"]),
            message=str(raw["message"]),
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _write_cache(status: UpdateStatus) -> None:
    """Сохраняет результат проверки обновлений в локальный JSON-кеш."""
    cache_path = _cache_file_path()
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = asdict(status)
        payload["cached_at"] = time.time()
        cache_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        # Ошибка записи кеша не должна ломать основной запуск программы.
        pass


def _fetch_text(url: str, timeout_sec: float) -> str:
    """Загружает текстовый ресурс по HTTPS (с защитой от не-HTTPS схем)."""
    if not url.startswith("https://"):
        raise ValueError(f"Unsupported URL scheme (https required): {url}")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"V1Wifi/{__version__}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # nosec B310 - проверено на https://
        return resp.read().decode("utf-8", errors="ignore")


def check_for_updates(timeout_sec: float = 2.0, force: bool = False) -> UpdateStatus:
    """Проверяет наличие новой версии на GitHub (Releases API, затем main/__init__.py)."""
    cfg = load_config()
    if not force and not cfg.get("check_updates_on_startup", True):
        return UpdateStatus(
            current_version=__version__,
            latest_version=__version__,
            update_available=False,
            source="disabled",
            release_url=RELEASES_PAGE_URL,
            checked_ok=False,
            message=pick("автопроверка отключена", "auto-check disabled"),
        )

    if not force:
        cached = _read_cache()
        if cached is not None:
            return cached

    latest_ver = ""
    release_url = RELEASES_PAGE_URL
    source = "github"

    # 1. Пробуем GitHub Releases API (/releases/latest)
    try:
        body = _fetch_text(RELEASES_API_URL, timeout_sec)
        data = json.loads(body)
        tag = str(data.get("tag_name", "")).strip()
        if tag:
            latest_ver = tag.lstrip("vV")
            release_url = str(data.get("html_url") or RELEASES_PAGE_URL)
            source = "release"
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        pass

    # 2. Если релизов ещё нет (404), проверяем версию в ветке main
    if not latest_ver:
        try:
            init_text = _fetch_text(RAW_INIT_URL, timeout_sec)
            m = VERSION_RE.search(init_text)
            if m:
                latest_ver = m.group(1).strip()
                source = "main"
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

    if not latest_ver:
        return UpdateStatus(
            current_version=__version__,
            latest_version=__version__,
            update_available=False,
            source="offline",
            release_url=RELEASES_PAGE_URL,
            checked_ok=False,
            message=pick("нет сети / GitHub недоступен", "offline / GitHub unreachable"),
        )

    is_newer = parse_semver(latest_ver) > parse_semver(__version__)
    msg = (
        pick(
            f"доступна v{latest_ver} (обновить: sudo ./update.sh)",
            f"v{latest_ver} available (update: sudo ./update.sh)",
        )
        if is_newer
        else pick(f"актуальная версия v{__version__}", f"up to date (v{__version__})")
    )
    status = UpdateStatus(
        current_version=__version__,
        latest_version=latest_ver,
        update_available=is_newer,
        source=source,
        release_url=release_url,
        checked_ok=True,
        message=msg,
    )
    _write_cache(status)
    return status
