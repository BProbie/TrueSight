"""应用配置：运行模式、保护等级、阈值与开关。

设计要点
--------
* **单一配置源**：所有可调参数集中在 :class:`Settings`，通过 ``TRUESIGHT_`` 前缀的
  环境变量或 ``.env`` 注入；嵌套项用双下划线分隔，例如
  ``TRUESIGHT_GOTO__MAX_REDIRECT_HOPS=3``。
* **无副作用**：构造 :class:`Settings` 只读值 —— 不建目录、不连库、不写日志。
* **可测试**：测试可传 ``_env_file=None`` 屏蔽本地 ``.env``，并直接覆盖字段。
* **隐私优先**：密钥统一使用 :class:`~pydantic.SecretStr`，禁止明文外泄。
"""

from __future__ import annotations

import enum
import os
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.build_info import bundled_edition
from app.core.runtime import bundle_dir, executable_dir, is_frozen
from app.utils.net import IPNetwork, parse_trusted_proxies

#: 打包运行时：**可写数据**放在可执行文件旁边，随 exe 移动、重启不丢。
#: 源码运行时：锚定到 ``server/``，避免依赖当前工作目录。
SERVER_ROOT: Path = executable_dir() if is_frozen() else Path(__file__).resolve().parents[2]

#: 仓库根目录（源码运行）或打包资源根目录（打包运行）。
REPO_ROOT: Path = bundle_dir() if is_frozen() else SERVER_ROOT.parent

#: 前端产物根目录：源码在仓库 ``frontend/``，打包后在 ``_MEIPASS/frontend``。
FRONTEND_ROOT: Path = REPO_ROOT / "frontend"

#: 配置文件搜索顺序。打包后优先读 exe 旁的 ``.env``，方便用户改端口/密钥。
ENV_FILES: tuple[str, ...] = (str(SERVER_ROOT / ".env"), ".env") if is_frozen() else (".env",)

#: 初始占位密钥。对外提供服务前必须替换。
PLACEHOLDER_SECRET = "CHANGE_ME_GENERATE_YOUR_OWN_KEY"


class RunMode(enum.StrEnum):
    """运行模式。

    * ``LOCAL``  —— 完整能力：检测引擎、管理后台、本地库、证据链。
    * ``PUBLIC`` —— 仅暴露中转与只读脱敏接口；不落原始敏感数据。
    """

    LOCAL = "local"
    PUBLIC = "public"


class Edition(enum.StrEnum):
    """构建版本（决定「有没有 A 端」）。

    * ``BUSINESS`` —— 交付给企业的 B 端产物：只有 ``/`` 与 ``/admin``，
      ``/root`` 的路由、前端产物与平台管理能力**在构建时就不存在**；
    * ``INTERNAL`` —— 自留的 B+A 端产物：额外提供 ``/root`` 平台控制台。

    为什么用构建级隔离而不是运行时开关
    ----------------------------------
    运行时开关只要一行配置就能打开，一旦配置被篡改或误发，企业就能看到平台
    入口；构建时剔除则是「代码根本不在产物里」，这是权限边界最可靠的形态。
    """

    BUSINESS = "business"
    INTERNAL = "internal"


def default_edition() -> Edition:
    """默认版本：打包产物内部记录的版本优先，其次源码默认 internal。

    环境变量 ``TRUESIGHT_EDITION`` 仍由 Pydantic 覆盖该默认值，供开发与
    CI 显式指定；交付产物不依赖环境变量，避免目标机改写。
    """
    return Edition(bundled_edition() or Edition.INTERNAL.value)


class PlatformSettings(BaseModel):
    """A 端平台租户与首个管理员的引导配置。

    首个平台管理员**不在接口里自助创建**：任何「谁先访问谁就是管理员」的
    初始化端点，在暴露到网络后都是接管漏洞。这里只接受部署者通过环境变量
    提供的一次性凭据，启动时幂等创建；未配置则 A 端无人可登录（明确降级）。
    """

    #: 平台租户标识（企业注册时该标识被列为保留字，无法占用）。
    tenant_slug: str = "platform"
    #: 平台租户展示名。
    tenant_name: str = "平台运营"
    #: 首个平台管理员用户名；留空表示不自动创建。
    bootstrap_username: str = "root"
    #: 首个平台管理员初始密码；默认 123456 仅用于内部部署首次登录。
    #:
    #: 首次启动会用它创建 root；已有平台账号时不会覆盖密码。登录后应立即修改，
    #: 这属于部署便利性优先的明确取舍，不是推荐的生产口令。
    bootstrap_password: SecretStr | None = SecretStr("123456")
    #: A 端会话 Cookie 名称（与 B 端完全分离）。
    cookie_name: str = "ts_root_session"
    #: 是否开放 A 端自助注册（默认开启；新账号直接拥有平台完整权限）。
    allow_registration: bool = True
    #: 平台账号注册令牌；留空表示不校验，配置后注册必须携带。
    #:
    #: 这是一个可选的加固项：A 端只在内部构建 + local 模式存在，默认注册
    #: 会创建完整权限账号；需要更严格时再配置令牌。
    registration_token: SecretStr | None = None


class FeaturesSettings(BaseModel):
    """页面与接口总开关（对应方案「服务」页，默认全开）。"""

    goto_enabled: bool = True
    report_enabled: bool = True
    dashboard_enabled: bool = True
    abuse_channel_enabled: bool = False


class GotoSettings(BaseModel):
    """``/api/v1/goto`` 决策策略。"""

    #: 单次跳转判定的时间预算。
    #:
    #: 标定依据：保护等级 ≥2 的判定包含「取 robots.txt + 抓取页面 + TLS 握手」
    #: 三次往返，1200ms 只能覆盖理想网络下的最快情况，稍有延迟就会超预算并
    #: 退化为 ``INDETERMINATE``（2 级下表现为多弹一次确认页）。2500ms 才能让
    #: 一轮内容研判正常跑完；确实超出预算的站点仍按设计走降级路径。
    decision_timeout_ms: int = Field(default=2500, ge=50, le=30_000)
    max_redirect_hops: int = Field(default=3, ge=1, le=10)
    ticket_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    #: 从该等级起要求「人工点击验证」。默认 3：2 级是性价比模式，
    #: 若在此就强制人机验证会显著损害正常业务体验（违背方案的「分级降级」要求）。
    human_verify_from_level: int = Field(default=3, ge=0, le=5)


class ReportSettings(BaseModel):
    """人工举报通道的人机验证策略。"""

    #: 举报提交时人机验证票据的有效期（秒）。
    #:
    #: 与 ``goto.ticket_ttl_seconds`` 分开：中转续行票据面向跳转场景，
    #: 举报验证票据面向提交表单，二者生命周期不应被绑死。
    human_verify_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    #: 是否启用「常驻验证票据」：默认关闭。
    #:
    #: 这是一个**人工设置、长期有效**的固定票据，用于受控渠道（批量导入、内部联调、
    #: 自有页面嵌入）跳过短时效人机验证。开启后知道该票据的人都能跳过验证，
    #: 因此默认关闭，并在界面上明确提示风险。
    standing_ticket_enabled: bool = False
    #: 常驻票据的取值；留空时不生效。只允许可见 ASCII 字符，避免不可见字符造成误判。
    standing_ticket: str = Field(default="", max_length=128)


class AbuseSettings(BaseModel):
    """反滥用：限流、可疑流量随机延迟，以及对上报通道的配置。"""

    rate_per_minute: int = Field(default=60, ge=1, le=100_000)
    burst: int = Field(default=20, ge=0, le=100_000)
    #: 受信任的反向代理地址（逗号分隔，支持 CIDR，例如 ``127.0.0.1,10.0.0.0/8``）。
    #:
    #: 只有来自这些地址的请求才会采信 ``X-Forwarded-For`` / ``X-Real-IP``；
    #: 默认留空表示**不信任任何代理头**，防止客户端伪造 IP 绕过限流与票据绑定。
    trusted_proxies: str = ""
    suspicious_delay_ms_min: int = Field(default=150, ge=0, le=10_000)
    suspicious_delay_ms_max: int = Field(default=600, ge=0, le=10_000)
    #: 上报通道形态：``dry_run``（默认，只生成不发送）/ ``webhook``。
    #:
    #: 默认必须是 dry_run：向注册商 / 反诈平台提交举报属于对外产生后果的动作，
    #: 未经人工确认不得自动发出（见 ``app.services.abuse``）。
    channel_mode: str = "dry_run"
    #: webhook 形态下的接收端点；缺失时自动降级为 dry_run。
    channel_endpoint: str = ""
    channel_api_key: SecretStr | None = None
    channel_timeout_seconds: float = Field(default=15.0, gt=0, le=120)

    @property
    def trusted_proxy_networks(self) -> tuple[IPNetwork, ...]:
        """受信代理网段（解析失败会在构造期抛出，而不是运行期静默）。"""
        return parse_trusted_proxies(self.trusted_proxies)

    @model_validator(mode="after")
    def _validate_delay_range(self) -> AbuseSettings:
        if self.suspicious_delay_ms_min > self.suspicious_delay_ms_max:
            raise ValueError("suspicious_delay_ms_min 不能大于 suspicious_delay_ms_max")
        if self.channel_mode.strip().lower() not in {"dry_run", "webhook"}:
            raise ValueError("channel_mode 只能是 'dry_run' 或 'webhook'")
        # 提前解析受信代理，避免非法 CIDR 直到第一次请求才暴露。
        _ = self.trusted_proxy_networks
        return self


class ScheduleSettings(BaseModel):
    """周期任务调度（APScheduler）。

    **默认关闭**：后台扫描会产生对外网络请求与存储写入，必须由管理员在
    管理后台显式开启，避免「装完就在别人站点上跑扫描」。

    间隔统一使用**秒**：分钟级无法表达「每 30 秒巡检一次」，而二期需要更细的
    调度粒度。下限 10 秒是安全底线 —— 再短会让单轮任务来不及结束就进入下一轮，
    对外请求也会变成事实上的压测。

    成本控制体现在三个上限上：候选生成量（``max_probe_per_scan``）、单次落库
    命中数（``max_findings_per_run``）与单次重扫记录数（``max_assessments_per_run``）。
    """

    enabled: bool = False
    typosquat_scan_seconds: int = Field(default=43_200, ge=10, le=604_800)
    new_domain_watch_seconds: int = Field(default=10_800, ge=10, le=604_800)
    content_check_seconds: int = Field(default=86_400, ge=10, le=604_800)
    forensics_seconds: int = Field(default=3_600, ge=10, le=604_800)
    abuse_report_seconds: int = Field(default=86_400, ge=10, le=604_800)
    #: 单个任务的执行上限；超时即中止并记为失败，避免某个任务卡死调度器。
    task_timeout_seconds: int = Field(default=900, ge=5, le=7200)
    max_probe_per_scan: int = Field(default=50, ge=1, le=1000)
    max_findings_per_run: int = Field(default=20, ge=1, le=500)
    max_assessments_per_run: int = Field(default=30, ge=1, le=1000)


class AiSettings(BaseModel):
    """AI 研判的成本与范围控制。

    只对「规则评分落在可疑灰区」的样本调用文本模型，并且结果只允许加分。
    这里的参数都可以在管理后台热更新：关掉开关后，检测立刻回到纯规则路径，
    不消耗任何模型额度。
    """

    #: 是否启用 AI 研判（检测加分）。默认开启，但没有配置文本模型时会明确降级。
    detection_enabled: bool = True
    #: 单次研判超时；超过即按能力失败处理（记录降级，不阻塞整体判定）。
    judgement_timeout_seconds: float = Field(default=12.0, gt=0, le=60)
    #: 发给模型的页面文本上限（字符）；越小越省 token。
    max_text_chars: int = Field(default=2000, ge=500, le=8000)


class AuthSettings(BaseModel):
    """B 端账号与登录策略（二期「注册登录」能力）。

    为什么默认 ``require_login=False``
    ----------------------------------
    一期是单机旁路组件，管理后台只在本机 ``local`` 模式下挂载，天然受「谁能
    碰到这台机器」保护。二期把 ``/`` 与 ``/admin`` 打包卖给企业后，必须在
    多用户环境里强制认证，但那属于 ``business`` 构建（模块 9）的默认值。
    这里保留开关而不是写死，既不让现有单机部署突然被锁在门外，又让托管
    部署可以一行配置开启强制登录。

    安全默认值
    ----------
    * ``allow_registration=True``：管理后台默认开放自助注册，部署方可在 ``.env``
      中显式关闭或设置邀请码；
    * 单账号只允许一个活跃会话（``max_sessions_per_user=1``），对应方案
      「一个账号最多只允许一台设备同时在线」；A 端可按用户调整；
    * 连续失败达到阈值即锁定一段时间，且错误信息不区分「用户不存在」与
      「密码错误」，避免账号枚举。
    """

    #: 是否启用账号体系（关闭后 ``/api/v1/auth`` 全部返回「功能未启用」）。
    enabled: bool = True
    #: 是否强制管理接口登录。单机部署默认关闭；托管部署应设为 true。
    require_login: bool = False
    #: 是否允许自助注册（会创建新租户与 owner 账号）。
    allow_registration: bool = True
    #: 注册邀请码；留空表示不校验。设置后注册必须携带，用于挡住公开批量注册。
    registration_invite_code: str = Field(default="", max_length=128)

    #: 找回密码的验证码模式：
    #: * ``stub``   —— 演示/开发用：只要请求格式合法，任意验证码都通过；
    #: * ``strict`` —— 真实校验（需要接入邮件/短信发送渠道）。
    verification_mode: str = "stub"
    #: 验证码有效期（秒）与长度（位）。
    verification_code_ttl_seconds: int = Field(default=600, ge=60, le=3600)
    verification_code_length: int = Field(default=6, ge=4, le=8)
    #: 是否允许通过 ``/api/v1/auth/setup`` 完成首次初始化。
    #:
    #: 内部构建默认允许；企业构建默认关闭 —— 「谁先访问谁就是管理员」的
    #: 初始化端点在交付产品里是接管漏洞，应由部署者预先建库或临时开启。
    allow_bootstrap: bool = False

    #: 会话绝对有效期（秒），默认 12 小时。
    session_ttl_seconds: int = Field(default=43_200, ge=300, le=2_592_000)
    #: 空闲超时（秒），默认 2 小时；期间无请求即失效。
    session_idle_seconds: int = Field(default=7_200, ge=300, le=2_592_000)
    #: 单账号最大同时在线会话数（默认 1：一个账号一台设备）。
    max_sessions_per_user: int = Field(default=1, ge=1, le=50)

    #: 连续失败多少次后锁定账号。
    max_failed_attempts: int = Field(default=5, ge=1, le=100)
    #: 锁定时长（秒）。
    lockout_seconds: int = Field(default=900, ge=30, le=86_400)
    #: 登录接口按客户端指纹限流（每分钟）与突发额度。
    login_rate_per_minute: int = Field(default=10, ge=1, le=1000)
    login_burst: int = Field(default=5, ge=1, le=1000)

    #: 密码最小长度；上限固定 128，避免超长输入拖慢哈希。
    password_min_length: int = Field(default=10, ge=8, le=128)

    #: 会话 Cookie 名称与 CSRF 请求头名称。
    cookie_name: str = "ts_session"
    csrf_header: str = "X-CSRF-Token"

    @model_validator(mode="after")
    def _validate_session_windows(self) -> AuthSettings:
        if self.session_idle_seconds > self.session_ttl_seconds:
            raise ValueError("session_idle_seconds 不能大于 session_ttl_seconds")
        if not self.cookie_name.strip():
            raise ValueError("cookie_name 不能为空")
        if self.verification_mode not in {"stub", "strict"}:
            raise ValueError("verification_mode 只能是 'stub' 或 'strict'")
        return self


class UiSettings(BaseModel):
    """管理后台列表的显示偏好。

    为什么放在后端设置而不是前端硬编码：单页条数决定「一屏能看多少」，
    与部署方的屏幕尺寸和排查习惯有关；写死在构建产物里就只能重新打包才能改。
    """

    findings_page_size: int = Field(default=10, ge=5, le=200)
    log_page_size: int = Field(default=10, ge=5, le=200)


class CrawlerSettings(BaseModel):
    """抓取行为与合规约束（robots、UA、超时、体积上限）。"""

    user_agent: str = "TrueSight-BrandProtect/0.1 (+https://example.com/security)"
    respect_robots: bool = True
    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    max_body_bytes: int = Field(default=2 * 1024 * 1024, ge=1024)


class SsrfSettings(BaseModel):
    """SSRF 防护策略。

    使用逗号分隔的字符串而非 list/tuple，避免依赖环境变量的 JSON 解析行为，
    同时让 ``.env`` 更易读。
    """

    allowed_schemes: str = "http,https"
    allowed_ports: str = "80,443"
    block_private_networks: bool = True

    @property
    def scheme_set(self) -> frozenset[str]:
        return frozenset(
            item.strip().lower() for item in self.allowed_schemes.split(",") if item.strip()
        )

    @property
    def port_set(self) -> frozenset[int]:
        ports: set[int] = set()
        for raw in self.allowed_ports.split(","):
            raw = raw.strip()
            if not raw:
                continue
            port = int(raw)
            if not 1 <= port <= 65535:
                raise ValueError(f"非法端口: {port}")
            ports.add(port)
        if not ports:
            raise ValueError("allowed_ports 不能为空")
        return frozenset(ports)

    @model_validator(mode="after")
    def _validate(self) -> SsrfSettings:
        # 提前触发解析，让非法配置在启动期而不是运行期暴露。
        if not self.scheme_set:
            raise ValueError("allowed_schemes 不能为空")
        _ = self.port_set
        return self


class LlmBootstrapProvider(BaseModel):
    """由环境变量引导的单供应商配置（单机调试用）。

    正式的多供应商配置存储在管理后台「模型」页（本地加密），不放在环境变量里。
    """

    name: str = "siliconflow"
    base_url: str = "https://api.siliconflow.cn/v1"
    api_key: SecretStr | None = None
    model_text: str = ""
    model_vision: str = ""
    #: 单次模型调用超时。
    #:
    #: 实测依据：带内联图片的视觉请求要先上传大体积图片（一张 150KB 截图约 4000
    #: token），长文本报告也要生成上千 token；30 秒经常不够，会把一次正常的
    #: 多模态研判误判成「上游超时」。默认放宽到 120 秒，并允许按部署调整。
    timeout_seconds: float = Field(default=120.0, gt=0, le=600)


class LlmSettings(BaseModel):
    """LLM 层设置。"""

    default_provider: str = ""
    bootstrap: LlmBootstrapProvider | None = None


class Settings(BaseSettings):
    """全局设置对象。"""

    model_config = SettingsConfigDict(
        env_prefix="TRUESIGHT_",
        env_nested_delimiter="__",
        env_file=ENV_FILES,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    mode: RunMode = RunMode.LOCAL
    #: 构建版本：企业交付包用 ``business``，自留 B+A 包用 ``internal``。
    edition: Edition = Field(default_factory=default_edition)
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    data_dir: Path = SERVER_ROOT / "data"
    #: 前端目录（含两个应用的构建产物）；源码指向仓库 ``frontend/``，
    #: 打包后指向 ``_MEIPASS/frontend``（由 PyInstaller 一并打进可执行文件）。
    frontend_dir: Path = FRONTEND_ROOT
    database_url: str = ""
    secret_key: SecretStr = SecretStr(PLACEHOLDER_SECRET)
    protection_level: int = Field(default=2, ge=0, le=5)
    public_base_url: str = "http://127.0.0.1:8000"

    features: FeaturesSettings = Field(default_factory=FeaturesSettings)
    goto: GotoSettings = Field(default_factory=GotoSettings)
    report: ReportSettings = Field(default_factory=ReportSettings)
    abuse: AbuseSettings = Field(default_factory=AbuseSettings)
    crawler: CrawlerSettings = Field(default_factory=CrawlerSettings)
    schedule: ScheduleSettings = Field(default_factory=ScheduleSettings)
    ai: AiSettings = Field(default_factory=AiSettings)
    ui: UiSettings = Field(default_factory=UiSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    platform: PlatformSettings = Field(default_factory=PlatformSettings)
    ssrf: SsrfSettings = Field(default_factory=SsrfSettings)
    llm: LlmSettings = Field(default_factory=LlmSettings)

    # -- 派生属性 ---------------------------------------------------------

    @property
    def is_local(self) -> bool:
        """是否为本地（全功能）模式。"""
        return self.mode is RunMode.LOCAL

    @property
    def is_public(self) -> bool:
        """是否为公网（只读脱敏）模式。"""
        return self.mode is RunMode.PUBLIC

    @property
    def is_internal(self) -> bool:
        """是否为自留的 B+A 构建（只有它才挂载 ``/root``）。"""
        return self.edition is Edition.INTERNAL

    @property
    def auth_enforced(self) -> bool:
        """管理接口是否必须登录。

        企业构建**强制**登录：即使配置文件把 ``auth.require_login`` 关掉，
        也不能让交付出去的管理后台裸奔。单机内部构建保留既有语义。
        """
        return bool(self.auth.enabled and (self.auth.require_login or not self.is_internal))

    @property
    def bootstrap_allowed(self) -> bool:
        """是否允许 Web 首次初始化（内部构建默认允许，企业构建默认禁止）。"""
        return bool(self.auth.enabled and (self.auth.allow_bootstrap or self.is_internal))

    @property
    def resolved_data_dir(self) -> Path:
        """把相对 ``data_dir`` 锚定到服务端根目录，返回绝对路径。"""
        path = self.data_dir
        if not path.is_absolute():
            path = (SERVER_ROOT / path).resolve()
        return path

    def data_path(self, *parts: str) -> Path:
        """在数据目录下拼接子路径。"""
        return self.resolved_data_dir.joinpath(*parts)

    def frontend_dist_path(self, app_name: str) -> Path:
        """某个前端应用的构建产物目录（``frontend/apps/<name>/dist``）。"""
        return self.frontend_dir.joinpath("apps", app_name, "dist")

    @property
    def resolved_database_url(self) -> str:
        """数据库连接串；未显式配置时使用数据目录下的 SQLite 文件。"""
        if self.database_url:
            return self.database_url
        db_file = self.data_path("db", "truesight.db")
        return f"sqlite+pysqlite:///{db_file.as_posix()}"

    def ensure_data_dirs(self) -> list[Path]:
        """创建数据目录及其子目录，返回本次确认存在的目录列表。

        显式调用（而非构造时副作用），避免测试与导入阶段产生文件系统写入。
        """
        created: list[Path] = []
        for sub in ("db", "evidence", "logs", "runtime"):
            target = self.data_path(sub)
            target.mkdir(parents=True, exist_ok=True)
            created.append(target)
        return created

    def security_warnings(self) -> list[str]:
        """返回启动期应打印的安全告警（不抛异常，保证开发环境可用）。"""
        warnings: list[str] = []
        if self.secret_key.get_secret_value() == PLACEHOLDER_SECRET:
            warnings.append(
                "主密钥 TRUESIGHT_SECRET_KEY 仍为占位值，对外提供服务前必须替换。"
                "（Security warning: TRUESIGHT_SECRET_KEY is still the placeholder value; "
                "replace it before exposing the service.）"
            )
        if self.is_public and not self.ssrf.block_private_networks:
            warnings.append("公网模式下已关闭 SSRF 内网防护，风险极高。")
        if self.is_public and self.debug:
            warnings.append("公网模式下开启了 debug，可能泄露内部堆栈信息。")
        if self.is_public and self.features.abuse_channel_enabled:
            warnings.append("公网模式不应启用自动举报通道。")
        if self.auth.enabled and self.auth.verification_mode == "stub":
            warnings.append(
                "找回密码验证码处于演示模式（stub）：任意验证码均可通过。"
                "上线前请切换为 strict 并接入邮件/短信发送渠道。"
            )
        if (
            self.is_internal
            and self.platform.bootstrap_password is not None
            and self.platform.bootstrap_password.get_secret_value() == "123456"
        ):
            warnings.append("A 端平台初始密码仍为默认值 123456，首次登录后请立即在「我的」中修改。")
        return warnings

    def compatibility_warnings(self) -> list[str]:
        """旧版配置的兼容性告警（升级后必须让用户看见，而不是静默忽略）。

        二期把周期任务间隔从分钟改成秒，旧的环境变量名不再被 Pydantic 读取。
        如果不提示，用户会以为「还是 720」，实际已经回到默认的 43200 秒 =
        12 小时 —— 两者语义不同，静默回退是最坏的体验。
        """
        legacy = sorted(
            key
            for key in os.environ
            if key.startswith("TRUESIGHT_SCHEDULE__") and key.endswith("_MINUTES")
        )
        if not legacy:
            return []
        return [
            "检测到旧版分钟级周期任务环境变量："
            + "、".join(legacy)
            + "。这些变量已不再读取，请改为对应的 *_SECONDS（数值乘以 60）。"
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """进程级单例设置。测试中可用 :func:`reset_settings_cache` 还原。"""
    return Settings()


def reset_settings_cache() -> None:
    """清空 :func:`get_settings` 的缓存（仅供测试与热重载使用）。"""
    get_settings.cache_clear()
