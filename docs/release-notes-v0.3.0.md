# HostRecon v0.3.0

Windows 构建与本地运行支持。

## 新增

- `windows/amd64`、`windows/arm64` 交叉构建。
- Windows 主机版本/架构/主机名采集。
- Windows 服务与进程枚举：`sc.exe`、`tasklist.exe`。
- Windows 隐藏属性支持；Windows 配置扩展名与系统目录排除。
- 外部规则支持 `platforms: [windows]`、Windows 绝对路径、`.exe` 进程匹配。
- Windows 包管理器采集明确跳过为 `unsupported_platform`。

## 平台行为

- 规则按 `runtime.GOOS` 过滤；Linux 内置规则在 Windows 不激活。
- Windows 可通过 `--scan-dir` 扫描授权应用目录，并发现隐藏配置候选。
- 环境变量、彩色终端、JSON schema 1.1 与敏感提取行为保持一致。
- Windows 服务/进程使用固定可执行文件和独立参数，不拼接 shell 命令。

## 验证

- Linux 单元测试、race 测试、集成测试通过。
- Windows amd64/arm64 二进制交叉构建成功，确认为 PE32+。
- Windows 二进制未在 Windows 实机执行验证。
- Windows 进程可执行路径、卷边界检测、包管理器采集未实现。
