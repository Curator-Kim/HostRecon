# 性能与兼容性测试记录

测试日期：2026-12-09（Asia/Shanghai）
代码版本：HostRecon 0.3.0，schema 1.1（性能样本沿用 0.2.0）
> 说明：本轮样本在 v0.2.0 默认配置下采集（环境变量与隐藏候选默认开启，敏感配置提取默认关闭）。
测试人：开发智能体（自动化执行）

## 1. 环境

| 项目 | 值 |
|---|---|
| 内核 | Linux 6.19.14+kali-amd64 x86_64 |
| 发行版 | Kali GNU/Linux 2026.2 |
| CPU | AMD Ryzen 9 7945HX（虚拟机，8 logical CPUs） |
| 内存 | 7.7 GiB |
| Go | go1.26.7 linux/amd64 |
| Go 模块 | `hostrecon`，依赖 `go.yaml.in/yaml/v3 v3.0.5`（vendored） |
| 已安装 dpkg 包数 | 3433 |
| 新采集开关 | 默认采集环境变量与隐藏候选；敏感配置提取默认关闭 |
| systemd | `/run/systemd/system` 存在 |
| 文件系统缓存 | 热缓存；未执行 `drop_caches` 等系统级修改 |

无法在非特权环境可靠制造冷缓存，因此**冷缓存数据未验证**；不将热缓存结果外推为冷缓存性能。所有样本为 3 次运行。计时由 Python `time.monotonic()` 测量，RSS 通过轮询 `/proc/<pid>/status` 的 `VmHWM` 获取。

## 2. 测试夹具

`scripts/perf.sh` 创建：

- standard：20,000 个 `*.conf` 普通文件，分布在 200 个目录。
- deep：100,000 个 `*.conf` 普通文件，分布在 1,000 个目录。
- 文件内容为合成字符串，不包含真实秘密。
- 同时存在的已知规则路径/glob 还会消耗约 66 个条目预算。
- `--workers 4`（默认值）。

## 3. 默认配置结果

v0.2.0 默认启用环境变量采集与隐藏候选发现，`--allow-sensitive` 仍关闭。`./scripts/perf.sh` 使用 `--max-files 22000` / `105000` 以便覆盖全部 20,000 / 100,000 个 fixture 文件及已知规则路径。

| 模式 | 样本耗时（秒） | 中位数 | 最大 | RSS 峰值（KiB） | 退出码 | 结果 |
|---|---|---:|---:|---:|---:|---|
| quick（真实本机） | 0.022 / 0.022 / 0.023 | 0.022 | 0.023 | 12,300 | 3 | complete=false, permission_limited；env=90 |
| standard（20,000 文件） | 0.218 / 0.223 / 0.262 | 0.223 | 0.262 | 23,736 | 3 | complete=false, permission_limited；unassociated=20,000 |
| deep（100,000 文件） | 0.976 / 0.954 / 0.926 | 0.954 | 0.976 | 72,840 | 3 | complete=false, permission_limited；unassociated=100,000 |

结论：

- 耗时与 RSS 均低于目标（quick ≤5s、standard ≤30s、deep ≤120s、RSS ≤128 MiB）。
- 本机存在普通用户不可读的 `/etc/redis/redis.conf`，因此 `complete=false` 且退出码为 3；两项扫描均处理了全部 fixture 条目（20,000 / 100,000 个未关联候选）。
- 环境变量默认采集增加约 90 个变量，RSS 增量在可接受范围内。
- 冷缓存未验证。

## 4. 新功能测试

| 场景 | 结果 |
|---|---|
| 默认环境变量采集 | 通过；敏感变量值默认 `null` |
| `--no-env` | 通过；environment 为空 |
| `--reveal-env` + `--no-env` | 退出码 2 |
| 默认隐藏文件发现 | 通过；`.hidden.conf` / `.env` 作为候选出现 |
| `--no-hidden` | 通过；隐藏候选不出现 |
| `--allow-sensitive` | 通过；key/password/token 值提取，限值生效 |
| 终端 evidence | 不输出；`grep -c evidence` 为 0 |

## 5. 构建与执行兼容性

执行 `./scripts/build.sh`，退出码 0：

| 目标 | 产物 | 结果 |
|---|---|---|
| linux/amd64 | `dist/hostrecon-linux-amd64` | 构建成功；本机执行 `--version` 成功；静态链接 ELF x86-64 |
| linux/arm64 | `dist/hostrecon-linux-arm64` | 交叉构建成功；静态链接 ELF aarch64；**未在 arm64 实机/qemu 执行** |
| windows/amd64 | `dist/hostrecon-windows-amd64.exe` | 交叉构建成功；PE32+ x86-64；**未在 Windows 实机执行** |
| windows/arm64 | `dist/hostrecon-windows-arm64.exe` | 交叉构建成功；PE32+ ARM64；**未在 Windows on ARM 实机执行** |

SHA-256、编译器版本、构建时间和执行验证状态记录在 `dist/build-info.txt` 与 `dist/SHA256SUMS`。

## 6. 功能测试命令

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `gofmt -l cmd internal tests` | 0 | 无输出 |
| `go vet ./...` | 0 | 通过 |
| `go test ./... -count=1` | 0 | 全部通过 |
| `go test -race ./... -count=1` | 0 | 全部通过，无 race 报告 |
| `go test ./tests/integration -count=1 -v` | 0 | 真实二进制构建、版本、规则校验、限定目录扫描通过 |
| `./scripts/build.sh` | 0 | amd64/arm64 构建、哈希与构建记录生成 |
| `./scripts/test.sh` | 0 | 格式、vet、普通测试、race、集成测试全部通过 |

## 7. 兼容性结论

- Linux amd64：构建与执行已验证。
- Linux arm64：构建已验证，执行未验证；不得宣称实机兼容。
- 386、ARMv5/ARMv7、Windows、macOS：未构建、未验证。
- 没有 systemd/包管理器的降级路径由单元 fixture 覆盖，未在对应真实发行版实机验证。
- 容器内仅验证当前环境识别逻辑，不穿透隔离。
