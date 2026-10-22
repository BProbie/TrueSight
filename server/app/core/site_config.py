"""根目录 ``truesight.config.json`` 的读取。

为什么单独一层
--------------
部署者更愿意改一个仓库根目录的配置文件，而不是在 ``server/.env`` 里找
``TRUESIGHT_*`` 变量。这个模块把「站点外观与公开参数」（Logo、默认统计窗口、
允许的 Host）从环境变量中拆出来，同时保持两条边界：

* **只提供默认值**：端口/模式由启动脚本读取后仍以环境变量注入，``.env`` 与
  显式环境变量继续拥有更高优先级；
* **失败不阻塞**：配置缺失、JSON 损坏、图片不存在都只记录中文降级说明，
  服务照常启动，前端回退到内置字形。

Logo 支持远程 URL、相对路径与绝对路径：相对路径锚定在配置文件所在目录
且不允许 ``../`` 越界；绝对路径（包括 Windows 的 ``D:\\...``）是部署者的
显式选择，可以指向任意目录，但仍只接受图片后缀。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import REPO_ROOT
from app.core.logging import get_logger, log_event
from app.core.runtime import executable_dir, is_frozen

logger = get_logger(__name__)

CONFIG_FILENAME = "truesight.config.json"
#: 允许作为 Logo 的图片后缀；不接受 SVG（避免把可执行脚本当图片处理）。
ALLOWED_LOGO_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif"})
#: 看板前端只提供这三档窗口，配置值必须落在其中。
DASHBOARD_WINDOWS = (7, 30, 90)
DEFAULT_DASHBOARD_DAYS = 30


@dataclass(frozen=True, slots=True)
class LogoConfig:
    """站点 Logo 设置。"""

    #: 图片地址：http(s) URL，或相对配置文件所在目录的本地路径。
    image: str = ""
    #: 图片不可用时的字形回退（默认眼睛 emoji）。
    fallback_glyph: str = "👀"
    #: 字形也无法渲染时的字母回退。
    fallback_letter: str = "T"


@dataclass(frozen=True, slots=True)
class SiteConfig:
    """根配置解析后的只读视图。"""

    logo: LogoConfig = field(default_factory=LogoConfig)
    dashboard_days: int = DEFAULT_DASHBOARD_DAYS
    allowed_hosts: tuple[str, ...] = ()
    public_base_url: str = ""
    #: 已验证存在的本地 Logo 文件；为空表示没有可用的本地图片。
    logo_path: Path | None = None
    #: 远程 Logo 地址；与 ``logo_path`` 二选一。
    logo_remote_url: str = ""
    #: 解析过程中的中文降级说明。
    warnings: tuple[str, ...] = ()

    @property
    def logo_url(self) -> str:
        """返回前端可直接使用的 Logo 地址；没有图片时为空串。"""
        if self.logo_remote_url:
            return self.logo_remote_url
        if self.logo_path is not None:
            return "/api/v1/site-logo"
        return ""


def default_config_path() -> Path:
    """根配置的默认位置。

    源码运行读取仓库根目录；打包运行优先读取可执行文件旁的配置，
    方便部署者在不解包的情况下修改。
    """
    if is_frozen():
        beside_exe = executable_dir() / CONFIG_FILENAME
        if beside_exe.is_file():
            return beside_exe
    return REPO_ROOT / CONFIG_FILENAME


def load_site_config(path: Path | None = None) -> SiteConfig:
    """读取并校验根配置；任何问题都退化为内置默认值。"""
    target = path or default_config_path()
    warnings: list[str] = []
    raw: dict[str, Any] = {}

    if not target.is_file():
        warnings.append(f"未找到根配置 {target.name}，已使用内置默认值")
    else:
        try:
            parsed = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            warnings.append(
                f"根配置读取失败（{target.name}）：{type(exc).__name__}，已使用内置默认值"
            )
        else:
            if isinstance(parsed, dict):
                raw = parsed
            else:
                warnings.append("根配置顶层必须是 JSON 对象，已使用内置默认值")

    logo_raw = _mapping(raw.get("logo"))
    logo = LogoConfig(
        image=_as_text(logo_raw.get("image"), default="", limit=2048),
        fallback_glyph=_as_text(logo_raw.get("fallback_glyph"), default="👀", limit=4),
        fallback_letter=_as_text(logo_raw.get("fallback_letter"), default="T", limit=2),
    )

    public_raw = _mapping(raw.get("public"))
    dashboard_days = _dashboard_days(public_raw.get("dashboard_days"), warnings)
    allowed_hosts = _allowed_hosts(public_raw.get("allowed_hosts"), warnings)
    public_base_url = _public_base_url(public_raw.get("base_url"), warnings)
    logo_path, logo_remote_url = _resolve_logo(logo.image, target.parent, warnings)

    for message in warnings:
        log_event(logger, 30, f"根配置降级：{message}")

    return SiteConfig(
        logo=logo,
        dashboard_days=dashboard_days,
        allowed_hosts=allowed_hosts,
        public_base_url=public_base_url,
        logo_path=logo_path,
        logo_remote_url=logo_remote_url,
        warnings=tuple(warnings),
    )


def _mapping(value: Any) -> dict[str, Any]:
    """只接受 JSON 对象，其余类型按空对象处理。"""
    return value if isinstance(value, dict) else {}


def _as_text(value: Any, *, default: str, limit: int) -> str:
    """取字符串并截断；空值或非字符串使用默认值。"""
    if not isinstance(value, str):
        return default
    text = value.strip()
    return text[:limit] if text else default


def _dashboard_days(value: Any, warnings: list[str]) -> int:
    """看板默认窗口只允许 7/30/90；其他值回退 30。"""
    try:
        days = int(value)
    except (TypeError, ValueError):
        return DEFAULT_DASHBOARD_DAYS
    if days not in DASHBOARD_WINDOWS:
        warnings.append(
            f"public.dashboard_days 只支持 {'/'.join(map(str, DASHBOARD_WINDOWS))}，"
            f"收到 {days}，已回退 {DEFAULT_DASHBOARD_DAYS}"
        )
        return DEFAULT_DASHBOARD_DAYS
    return days


def _allowed_hosts(value: Any, warnings: list[str]) -> tuple[str, ...]:
    """允许的 Host 列表；空列表表示不启用 Host 限制。"""
    if value is None:
        return ()
    if not isinstance(value, list):
        warnings.append("public.allowed_hosts 必须是字符串数组，已忽略")
        return ()
    hosts: list[str] = []
    for item in value:
        if not isinstance(item, str):
            warnings.append("public.allowed_hosts 含非字符串项，已忽略该项")
            continue
        host = item.strip()
        if not host:
            continue
        if "/" in host or "://" in host:
            warnings.append(f"public.allowed_hosts 的「{host}」不是主机名，已忽略")
            continue
        hosts.append(host)
    return tuple(hosts)


def _public_base_url(value: Any, warnings: list[str]) -> str:
    """公网地址必须是 http(s)，避免生成 javascript: 之类的跳转链接。"""
    if not isinstance(value, str):
        return ""
    text = value.strip().rstrip("/")
    if not text:
        return ""
    if not text.startswith(("http://", "https://")):
        warnings.append("public.base_url 必须以 http:// 或 https:// 开头，已忽略")
        return ""
    return text


def _resolve_logo(image: str, base_dir: Path, warnings: list[str]) -> tuple[Path | None, str]:
    """把 Logo 配置解析为「本地文件或远程 URL」。

    绝对路径允许指向任意位置（Windows 盘符路径也属于此类）；相对路径必须
    留在配置目录内。后缀不合法或文件不存在时回退字形，而不是让服务报错。
    """
    if not image:
        return None, ""
    if image.startswith(("http://", "https://")):
        return None, image

    base = base_dir.resolve()
    candidate = Path(image)
    # 绝对路径（例如 Windows 的 D:\...）是部署者的显式选择，允许读取任意位置
    # 的图片；相对路径仍锚定在配置文件目录内，避免无意的 ../ 越界。
    explicit_absolute = candidate.is_absolute()
    if not explicit_absolute:
        candidate = base / candidate
    try:
        resolved = candidate.resolve()
    except OSError:
        warnings.append("Logo 图片路径无法解析，已使用字形回退")
        return None, ""

    if not explicit_absolute and not resolved.is_relative_to(base):
        warnings.append("Logo 的相对路径不能离开配置文件所在目录，已使用字形回退")
        return None, ""
    if resolved.suffix.lower() not in ALLOWED_LOGO_SUFFIXES:
        warnings.append("Logo 图片只支持 PNG/JPG/JPEG/WEBP/GIF，已使用字形回退")
        return None, ""
    if not resolved.is_file():
        warnings.append("Logo 图片不存在，已使用字形回退")
        return None, ""
    return resolved, ""


__all__ = [
    "ALLOWED_LOGO_SUFFIXES",
    "CONFIG_FILENAME",
    "DASHBOARD_WINDOWS",
    "LogoConfig",
    "SiteConfig",
    "default_config_path",
    "load_site_config",
]
