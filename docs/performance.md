# 性能与兼容性测试记录

测试日期：2026-12-04（Asia/Shanghai）
代码版本：HostRecon 0.1.0，schema 1.0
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

## 3. 默认预算结果

使用计划默认预算：standard `--max-files 20000`，deep `--max-files 100000`。由于已知规则 glob 也计入共享预算，在恰好 20,000/100,000 个扫描文件时会先耗尽预算并返回部分报告（退出码 3），这是预期语义。

| 模式 | 样本耗时（秒） | 中位数 | 最大 | RSS 峰值（KiB） | 退出码 | 结果 |
|---|---|---:|---:|---:|---:|---|
| quick（真实本机） | 0.018 / 0.022 / 0.017 | 0.018 | 0.022 | 10,100 | 3 | complete=false, permission_limited |
| standard（20,000 文件） | 0.221 / 0.206 / 0.233 | 0.221 | 0.233 | 21,424 | 3 | complete=false, budget limit |
| deep（100,000 文件） | 0.848 / 0.836 / 0.844 | 0.844 | 0.848 | 74,304 | 3 | complete=false, budget limit |

结论：默认预算下的耗时与 RSS 均显著低于目标（quick ≤5s、standard ≤30s、deep ≤120s、RSS ≤128 MiB）。本机 quick 因普通用户无法读取 `/etc/redis/redis.conf` 而返回 `permission_limited`；standard/deep 的默认预算运行因共享预算耗尽返回部分报告。两种部分完成状态均输出有效 JSON 和明确原因。

## 4. 完成运行结果

为覆盖全部 20,000/100,000 个扫描文件并容纳已知规则路径，额外使用 `--max-files 22000` / `105000` 运行 `./scripts/perf.sh`：

| 模式 | 样本耗时（秒） | 中位数 | 最大 | RSS 峰值（KiB） | 退出码 | 结果 |
|---|---|---:|---:|---:|---:|---|
| standard | 0.225 / 0.231 / 0.242 | 0.231 | 0.242 | 21,276 | 0 | complete=true, unassociated=20,000 |
| deep | 0.914 / 0.892 / 0.887 | 0.892 | 0.914 | 69,132 | 0 | complete=true, unassociated=100,000 |

均低于建议目标。结果证明大列表通过流式 JSON 输出和共享只读元数据可在 128 MiB RSS 内完成。

## 5. 构建与执行兼容性

执行 `./scripts/build.sh`，退出码 0：

| 目标 | 产物 | 结果 |
|---|---|---|
| linux/amd64 | `dist/hostrecon-linux-amd64` | 构建成功；本机执行 `--version` 成功；静态链接 ELF x86-64 |
| linux/arm64 | `dist/hostrecon-linux-arm64` | 交叉构建成功；静态链接 ELF aarch64；**未在 arm64 实机/qemu 执行** |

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
