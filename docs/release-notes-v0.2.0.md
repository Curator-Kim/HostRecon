# HostRecon v0.2.0

在 v0.1.0 的基础上增加可选的运行时环境、隐藏配置候选与敏感配置值采集能力，同时保持默认运行的最小数据原则。

## 新增能力

- 环境变量采集默认开启；敏感值默认掩码。
- `--no-env`：关闭默认环境变量采集。
- `--reveal-env`：输出敏感环境变量明文。
- 隐藏 dotfile 配置候选默认纳入显式 `--scan-dir`；`--no-hidden` 关闭。
- `--allow-sensitive`：从已发现、可读的配置文件中提取 key/password/token 类敏感值。
- JSON schema 1.1：新增 `environment`、`excluded_paths`、`sensitive_findings`、`sensitive_scan`。
- `excluded_paths` 记录被隐藏文件策略或敏感文件名跳过的路径及原因。

## 行为变更

- 终端报告不再打印逐路径 evidence；证据仍保留在 JSON。
- 版本升级到 0.2.0，schema 升级到 1.1。
- `--reveal-env` 在 `--no-env` 下非法。

## 安全边界

- 环境变量和隐藏配置候选默认采集；配置敏感值提取默认关闭。
- 环境变量敏感值默认输出 `null`。
- 配置敏感值读取仅在显式 `--allow-sensitive` 时进行，且限制文件数、单文件大小、单值与总 finding 数。
- 敏感提取不跟随符号链接，不读取 FIFO/设备，不扩大扫描范围。
- 即使启用 `--hidden`，凭证、私钥、备份、数据库、日志文件仍被排除。
- 敏感报告属于高敏感数据，应限制访问与传输。

## 验证

- `./scripts/test.sh`：格式、vet、普通测试、race、真实二进制集成测试通过。
- 新增单元/集成测试覆盖：敏感值提取、掩码/明文环境变量、隐藏文件开关、excluded_paths、目标过滤。
- amd64 实际执行验证；arm64 交叉构建验证，未在 arm64 实机执行。

## 资产

- `hostrecon-linux-amd64`
- `hostrecon-linux-arm64`
- `SHA256SUMS`
- `build-info.txt`
