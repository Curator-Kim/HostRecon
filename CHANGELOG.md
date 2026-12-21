# Changelog

## v0.3.1 - 2026-12-21

### Fixed

- 修复 Windows 上加载 Linux 内置规则时 `config_patterns "/etc/..."` 被误判为非绝对路径的问题。
- `fsutil.CleanPattern` 改为跨平台解析：同时接受 Unix `/...`、Windows `C:\...` / `C:/...` 和 UNC 路径。
- 增加 Unix/Windows/UNC 模式校验与回归测试。

## v0.3.0 - 2026-12-09

### Added

- Windows amd64/arm64 交叉构建目标。
- Windows 主机版本、架构、主机名采集。
- Windows 服务/进程采集：固定参数 `sc.exe`、`tasklist.exe`。
- Windows 隐藏文件属性识别；Windows 配置扩展名与系统目录排除。
- 外部 Windows 规则支持 `platforms: [windows]`、Windows 绝对路径和 `.exe` 进程名。
- Windows 包管理器状态明确标记为 `unsupported_platform`。

### Changed

- 平台能力探测拆分为通用 `internal/platform`。
- 规则按当前操作系统过滤，Linux 内置规则不会在 Windows 激活。
- 版本升级到 0.3.0；JSON schema 保持 1.1。

## v0.2.1 - 2026-12-09

### Changed

- 终端环境变量区域只打印敏感 key 行；普通环境变量仍保留在 JSON。
- 增加 ANSI 彩色终端输出：`--color auto|always|never`。
- 敏感环境变量名称/值与敏感配置 finding 使用高亮颜色。
- 状态、覆盖模块和关键标题按语义着色；JSON 与 `-o` 文件输出不着色。

### Fixed

- `--color=auto` 在非终端输出与 JSON 输出中保持无色。
- 环境变量终端输出不再泄露普通变量值。

## v0.2.0 - 2026-12-08

### Added

- 环境变量采集默认开启，采集当前进程与规则匹配进程的环境变量；敏感值默认输出 `null`。
- `--no-env`：关闭默认环境变量采集。
- `--reveal-env`：输出敏感环境变量明文。
- 隐藏 dotfile 配置候选默认纳入显式 `--scan-dir`；`--no-hidden` 可关闭。
- `--allow-sensitive`：从已发现的可读配置文件中提取 key/password/token 类敏感值。
- JSON `environment`、`excluded_paths`、`sensitive_findings`、`sensitive_scan` 字段；schema 升级到 1.1。
- 扫描策略跳过的隐藏/敏感路径写入 `excluded_paths`，保留覆盖可解释性。
- 敏感提取限制：2,000 文件、单文件 256 KiB、单值 1,024 字节、500 findings；超限记录 `coverage.limits_hit`。
- 新增 `internal/secret` 包与独立测试。

### Changed

- 终端报告不再打印逐路径 evidence；evidence 仅保留在 JSON。
- CLI 版本升级到 0.2.0，JSON schema 升级到 1.1。
- `--reveal-env` 在 `--no-env` 下非法。

### Security

- 环境变量与隐藏候选默认采集；敏感配置值提取默认关闭。
- 环境变量敏感值默认掩码，配置敏感值仅在显式 `--allow-sensitive` 时读取。
- 敏感提取不跟随符号链接、不读取 FIFO/设备，不扩大扫描范围。
- 即使 `--hidden`，凭证、私钥、备份、数据库、日志文件仍被排除。

## v0.1.0 - 2026-12-04

首个 MVP 版本。

### Added

- 离线、只读的 Linux 主机资产与配置文件发现 CLI。
- 主机、systemd 运行单元、`/proc` 进程身份、dpkg/RPM 软件包元数据采集。
- 30 条内嵌声明式 YAML 软件规则，覆盖 Web、数据库、中间件、系统服务与容器。
- 外部规则目录加载、严格字段校验、ID 冲突检测与显式覆盖。
- 软件实例、服务、包、配置路径、状态、置信度与证据关联。
- 显式 `--scan-dir` 受限遍历，支持深度、条目、超时、并发与符号链接/挂载边界安全控制。
- table/JSON 输出、JSON schema 1.0、覆盖范围与降级状态。
- 单元测试、规则正负 fixture、race 测试、真实二进制集成测试。
- Linux amd64/arm64 构建脚本与 amd64 实际执行验证。
- README、规则文档、架构文档、schema、性能记录与合成示例报告。

### Security boundaries

- 不读取配置正文、完整命令行、环境变量、凭据、私钥、数据库或日志内容。
- 不修改系统配置、服务、软件包或权限。
- 运行期离线，不启动监听服务，不发起网络请求。
- 普通用户可运行，不自动提权。
