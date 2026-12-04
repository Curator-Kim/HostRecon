# HostRecon

HostRecon 是一个面向**获得明确授权的 Linux 主机**的离线、只读主机资产与配置文件发现工具。它把软件规则、运行服务/进程元数据、软件包登记信息和受限路径扫描关联为可解释的：

**软件实例 — 服务 — 安装/包身份 — 配置文件 — 发现依据**

> 授权要求：仅在你拥有或已获得书面授权的主机上运行。HostRecon 不会自动提权、修改配置、启动/停止服务、安装软件或访问网络。

## 1. 当前交付状态

本仓库已实现 PLAN.md 中 P0–P7 的 MVP 范围：

- Go CLI：`hostrecon`，版本 `0.1.0`，JSON schema `1.0`。
- Linux amd64/arm64 交叉构建脚本与本地 amd64 实际执行验证。
- 30 条内嵌 YAML 软件规则，支持外部规则目录、严格校验与显式 ID 覆盖。
- Linux 主机信息、systemd 运行单元、`/proc` 进程身份、dpkg/RPM 包元数据采集。
- 显式 `--scan-dir` 限定目录扫描、深度/条目/超时预算、符号链接和特殊文件防护。
- 终端与 JSON 输出、覆盖范围、限制与降级状态、退出码。
- 单元测试、规则正/负 fixture 测试、集成测试、race 检测、示例报告与文档。

实际测试结果见 [TASKS.md](TASKS.md)，性能与兼容性记录见 [docs/performance.md](docs/performance.md)，详细规则见 [docs/rules.md](docs/rules.md)，输出契约见 [docs/schema.md](docs/schema.md)。

## 2. 安全与数据边界

HostRecon 的设计优先级是：**安全边界、可解释性、证据可追溯、工程可维护性**，然后才是软件覆盖率。

- 只读：只创建用户指定位置的报告文件。
- 离线：运行时不发起网络请求，不启动监听端口。
- 不读取配置正文、日志正文、数据库内容、完整进程命令行或环境变量。
- 不采集密码、令牌、私钥、认证材料、用户私人文件。
- 不跟随最终符号链接；父目录符号链接解析后若越出授权根则跳过。
- 不跨越挂载点，不阻塞于 FIFO、设备、socket 等特殊文件。
- 不默认递归扫描 `/`、`/etc` 或用户目录；额外目录必须通过 `--scan-dir` 显式授权。
- 外部规则是纯声明式 YAML；拒绝未知字段、命令、脚本、递归 glob 和越界路径。

## 3. 构建

环境要求：

- Go 1.26.7（开发验证版本）
- Linux 构建主机；运行目标为 Linux
- 无 CGO 依赖

仓库已包含 `vendor/`、`go.sum`，构建阶段无需下载依赖：

```bash
go fmt ./...
go vet ./...
go test ./...
go test -race ./...

mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -trimpath -buildvcs=false -o dist/hostrecon-linux-amd64 ./cmd/hostrecon
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -trimpath -buildvcs=false -o dist/hostrecon-linux-arm64 ./cmd/hostrecon
```

或使用交付脚本：

```bash
./scripts/build.sh
./scripts/test.sh
```

`scripts/build.sh` 会在 `dist/` 生成两个架构的二进制、`SHA256SUMS` 与 `build-info.txt`，并实际执行本机 amd64 产物的 `--version`。arm64 产物除非有可用的 qemu/arm64 运行环境，否则只记录“交叉构建成功、未在目标架构实机执行”。

依赖：

- `go.yaml.in/yaml/v3 v3.0.5`（规则 YAML 解析；固定版本并记录于 `go.sum`）

## 4. 快速使用

```bash
# 帮助与版本
./dist/hostrecon-linux-amd64 --help
./dist/hostrecon-linux-amd64 --version

# 快速扫描（已知路径 + 服务/进程，默认 5s）
./dist/hostrecon-linux-amd64 --mode quick

# 标准扫描，JSON 输出
./dist/hostrecon-linux-amd64 --mode standard --format json -o report.json

# 仅关注 Nginx 的配置相关字段
./dist/hostrecon-linux-amd64 --config-only --target nginx

# 显式授权一个应用目录进行深度扫描
./dist/hostrecon-linux-amd64 --mode deep \
  --scan-dir /opt/approved-app --depth 5 --timeout 60s --format json

# 规则管理
./dist/hostrecon-linux-amd64 --list-rules
./dist/hostrecon-linux-amd64 --validate-rules --rules ./approved-rules
```

`--scan-dir` 只允许在 `standard` 或 `deep` 模式使用，以避免与 `quick` 的“不做通用递归扫描”语义冲突。

## 5. CLI 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--mode` | `quick` | `quick` / `standard` / `deep` |
| `--config-only` | false | 只保留软件与配置相关字段及覆盖信息 |
| `--target` | 无 | 按规则 ID 过滤，支持逗号分隔多个 ID |
| `--scan-dir` | 无 | 显式授权的应用目录，可重复 |
| `--depth` | 4 | 扫描目录深度上限，1–64 |
| `--timeout` | 按模式 | Go duration，例如 `60s` |
| `--max-files` | 按模式 | 访问条目预算；目录项与 glob 命中共享 |
| `--workers` | 4 | 并发元数据检查工作者，1–64 |
| `--format` | `table` | `table` / `json` |
| `-o, --output` | stdout | 独占创建，权限 `0600`；默认不覆盖 |
| `--rules` | 无 | 外部规则目录 |
| `--allow-rule-override` | false | 显式允许外部规则替换内置规则 ID |
| `--list-rules` | false | 列出成功加载的规则后退出 |
| `--validate-rules` | false | 仅校验规则后退出，不扫描主机 |
| `--no-hostname` | false | 不采集和输出主机名 |
| `--version` | false | 显示版本 |
| `-h, --help` | false | 显示帮助 |

## 6. 模式与预算

| 模式 | 采集范围 | 默认超时 | 默认条目预算 |
|---|---|---:|---:|
| quick | 已知配置路径、规则 glob、服务/进程、主机信息 | 5s | 不启用通用递归扫描；glob 另有独立上限 |
| standard | quick + dpkg/RPM 元数据 + 显式目录候选扫描 | 30s | 20,000 |
| deep | standard + 更大的显式目录预算 | 120s | 100,000 |

预算耗尽、超时、权限不足、模块不可用时会输出已完成的部分报告，并以退出码 `3` 返回。

## 7. 输出

- stdout 只输出所选报告，诊断信息写入 stderr，确保 JSON 可直接解析。
- JSON schema 版本为 `1.0`，字段使用 snake_case。
- 未知版本为 `null`；不可判断的可读性为 `null`；不存在与权限不足通过 `check_status` 区分。
- 终端输出按软件实例分组展示路径、状态、置信度、权限和证据。
- 完整契约见 [docs/schema.md](docs/schema.md) 与 [docs/schema.json](docs/schema.json)。

证据强度（启发式，不是概率）：

| 证据/条件 | 置信度 |
|---|---:|
| 运行服务/进程 + 已知规则或包登记路径 | 95（`active`） |
| 服务声明（当前 MVP 预留 `referenced` 语义） | 85 |
| 软件包登记 conffile | 75（`installed`） |
| 默认规则/配置模式命中 | 65（`candidate`） |
| 授权目录文件名候选 | 40（`candidate`） |

路径存在本身**不会**产生 `active`。运行中软件命中的非标准扫描路径仍为 `candidate`。同一路径的多个证据会合并，但不会无条件累加至 100。

## 8. 退出码

| 退出码 | 含义 |
|---:|---|
| 0 | 在指定范围和预算内完成；允许未命中规则 |
| 1 | 致命错误，无法生成有效报告 |
| 2 | 参数或规则非法 |
| 3 | 部分完成（超时、权限受限、模块不可用、预算耗尽），尽量输出有效报告 |

## 9. 规则与覆盖范围

内置规则位于 `internal/rules/builtin/`，通过 `go:embed` 打包；不存在第二套易漂移的规则源。首批规则覆盖 Web、数据库、中间件、系统服务、容器五类，共 30 项。

规则格式、安全约束和完整清单见 [docs/rules.md](docs/rules.md)。示例外部规则见 `examples/rules/custom-example.yaml`。

## 10. 已知限制

- 仅实现 Linux 本地扫描；Windows/macOS、386、ARMv5/ARMv7 未在目标实机验证。
- systemd 仅在当前根文件系统且 `/run/systemd/system` 存在时启用；其他 init 系统退化为 `/proc` 进程身份与路径规则。
- Debian/dpkg 直接解析本地 status；RPM 使用固定参数命令查询。无包管理器时模块降级，其他模块继续。
- `active` 是启发式：运行证据 + 已知/包登记配置路径，不保证磁盘内容与内存中实际加载内容一致。
- 不解析配置文件引用关系；未来如实现需单独设计内容最小化与路径指令白名单。
- 非标准路径发现依赖显式 `--scan-dir` 和规则中的 `config_filenames`，不能外推为全主机发现率。
- 普通用户可能无法读取部分目录；结果会标记 `permission_denied` 并以部分完成返回。
- 容器中只识别当前运行环境，不穿透容器隔离、不访问宿主机挂载或特权容器接口。

## 11. 故障处理

| 现象 | 处理 |
|---|---|
| `packages: no supported package database` | 目标系统无 dpkg/RPM 元数据，或当前用户不可读；配置路径规则仍会运行 |
| `process metadata unavailable` | `/proc` 不可用；规则和显式目录扫描仍会运行 |
| JSON 输出为空 | 检查是否使用了 `-o`；stdout 在写文件时保持为空 |
| 退出码 3 | 查看 `coverage.limits_hit`、`coverage.warnings` 与 `coverage.collectors` |
| 输出文件已存在 | 工具默认不覆盖；改用新路径，避免误改历史报告 |
| 规则冲突 | 修改外部规则 ID；只有明确理解影响时才使用 `--allow-rule-override` |

## 12. 开发与验证

```bash
./scripts/test.sh
```

该脚本执行格式检查、`go vet`、普通测试、race 测试和二进制集成测试。性能测试使用 `./scripts/perf.sh`。静态测试 fixture 位于 `testdata/fixture-host/`，集成测试位于 `tests/integration/`，测试条件与结果记录在 `docs/performance.md`。

项目结构遵循 PLAN.md：`cmd/`、`internal/{app,model,collector,discovery,rules,platform,fsutil,output,testutil}`、`testdata/`、`tests/integration/`、`scripts/`、`docs/`、`examples/`。平台相关能力封装在 collector/fsutil 的 Linux 实现中。

## 13. 版本

- HostRecon: `0.1.0`
- JSON schema: `1.0`
- 规则 schema: `1`
- 开发验证 Go: `1.26.7 linux/amd64`
