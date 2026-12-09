# HostRecon 架构

## 1. 数据流

```text
CLI 参数/范围校验
  -> 规则加载与严格校验
  -> 主机/服务/进程/软件包采集（可降级）
  -> 规则候选 + 包 conffile + 显式目录扫描
  -> 统一路径元数据检查（并发、预算、范围）
  -> 软件实例/证据/状态/置信度关联
  -> 覆盖范围与警告
  -> 终端或 JSON 输出
```

采集器不直接输出报告；规则不执行命令；输出层只消费白名单数据模型。

## 2. 模块

| 路径 | 职责 |
|---|---|
| `cmd/hostrecon` | 进程入口；信号取消 |
| `internal/app` | flag 解析、范围/模式校验、编排、退出码、输出文件 |
| `internal/model` | JSON 1.0 数据模型、状态常量、Scope、Budget、错误分类 |
| `internal/rules` | 内嵌/外部 YAML 加载、严格校验、匹配辅助 |
| `internal/collector` | 主机、systemd/进程、dpkg/RPM 元数据 |
| `internal/fsutil` | fixture 根映射、范围/符号链接检查、受限遍历、隐藏文件策略、glob |
| `internal/secret` | 显式启用的配置敏感值提取与长度/数量限制 |
| `internal/discovery` | 候选收集、并发路径检查、证据合并、状态/置信度 |
| `internal/output` | 稳定 JSON、彩色终端报告；终端仅打印敏感环境变量行 |
| `internal/testutil` | 隔离 fixture 构造 |
| `tests/integration` | 构建真实二进制并执行 CLI/扫描 |

## 3. 范围模型

`model.Scope` 是唯一范围来源：

- 模式、根、显式扫描目录、深度、条目预算、工作数、超时、目标、主机名开关。
- 默认路径精确检查根：`/etc`、`/usr/local/etc`、`/usr/local`、`/opt`、显式扫描目录。
- 模式展开根：`/etc`、`/usr/local/etc`、显式扫描目录。
- 包 conffile 根：`/etc`、`/usr/local/etc`、显式扫描目录。
- 目录扫描只使用显式 `--scan-dir`。

路径检查状态：`ok`、`not_found`、`permission_denied`、`wrong_type`、`symlink_skipped`、`out_of_scope`、`unchecked`。不存在与权限失败不混淆。

## 4. 资源控制

- 单一 `Budget` 同时计入 glob 命中与目录项，默认 20,000/100,000。
- 每模式最多 256 个 glob 匹配；全局模式展开上限 4,096；包 conffile 候选上限 10,000。
- 目录深度 1–64，默认 4。
- 路径元数据检查使用 1–64 个工作者，默认 4；共享只读结果映射由互斥锁保护。
- 所有循环检查 context；取消后返回已有部分结果。
- 目录使用分块 `ReadDir(256)` 流式读取，在条目预算耗尽时立即停止，不一次性分配巨大目录项数组；FIFO/设备/socket 跳过。
- 符号链接不跟随；父目录解析后若越出授权根则跳过。

## 5. 证据与状态

- `default_rule`：规则默认路径命中。
- `config_pattern`：受限 glob 命中。
- `package_conffile`：匹配软件的包登记 conffile。
- `directory_scan`：显式扫描目录中的配置候选。
- `excluded_paths` 记录显式扫描目录内因隐藏文件策略或敏感文件名被跳过的路径。
- 服务/进程证据在当前模型中驱动实例 `runtime_status`；不把完整命令行写入证据。

状态规则：

- `active`: 运行时证据 + 已知规则/包登记路径；置信度至少 95。
- `installed`: 包 conffile 命中但未运行；置信度 75。
- `candidate`: 默认/模式/扫描候选；65 或 40。
- `unknown`: 权限不足、类型不符、符号链接跳过或证据不足。
- 路径存在不是 `active` 的充分条件。
- 同一路径在多个规则实例中出现时保留关联并生成歧义警告，例如 MySQL/MariaDB 共用 `/etc/my.cnf`。
- 大列表 JSON 使用逐项流式编码，避免在内存中构造完整文档副本。

## 6. 可选数据采集

- Linux：环境变量采集默认开启：当前进程环境 + 规则匹配进程的 `/proc/<pid>/environ`；Windows 仅采集当前进程环境。敏感变量默认值为 `null`，`--reveal-env` 后才输出明文，`--no-env` 关闭。
- Windows：服务/进程使用 `sc.exe`、`tasklist.exe`；包管理器标记 `unsupported_platform`；规则按 `windows` 平台过滤。
- 隐藏文件发现默认开启：仅影响 `--scan-dir` 遍历，允许 `.env`、`.hidden.conf` 等配置候选；凭证、私钥、备份、数据库、日志仍排除，`--no-hidden` 关闭。
- `--allow-sensitive`：只读取已发现且 `check_status=ok`、`readable=true` 的配置候选；最多 2,000 文件、单文件 256 KiB、单值 1,024 字节、500 findings。实现见 `internal/secret`。
- 敏感提取不跟随符号链接，不读取设备/FIFO，不扩大扫描范围。

## 7. 降级

- 无 systemd：使用 `/proc` 进程身份。
- 无 `/proc`：记录 `process metadata unavailable`，规则/目录仍运行。
- 无 dpkg/RPM：包模块降级，退出码 3，其余模块继续。
- 权限不足：记录路径与警告，返回部分结果。
- 超时/预算：停止新增工作，输出有效部分报告。
- 外部规则错误：退出码 2，不扫描主机。

## 8. 退出码

`0` 完成；`1` 致命；`2` 参数/规则非法；`3` 部分完成。部分完成仍输出有效 JSON/终端报告。

## 9. 测试策略

- 每条规则至少一个正向和一个负向 fixture。
- 权限、符号链接循环/越界、FIFO、深度、预算、超时、取消。
- dpkg/RPM fixture、无包管理器降级。
- MySQL/MariaDB 同路径不合并。
- 运行/未运行、包已装未运行、示例配置残留。
- 默认运行时模拟秘密标记不得出现在 stdout/stderr/JSON；仅 `--allow-sensitive` / `--reveal-env` 显式启用后允许输出。
- 终端不得打印 evidence。
- JSON 可解析且重复运行稳定。
- 集成测试构建真实二进制并执行限定目录扫描。
