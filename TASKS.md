# HostRecon 开发任务清单

> 依据：`HostRecon_PLAN.md`（仓库内以 `PLAN.md` 软链接引用）。
> 验收原则：未经执行测试的工作不得标记 DONE；部分完成必须记录原因和实际覆盖范围。
> 最后更新：2026-12-09（Asia/Shanghai）。

## 总体状态

| 阶段 | 内容 | 状态 | 最近验证 |
|---|---|---|---|
| P0 | 环境检查、Go 项目初始化、任务清单、基础 README | DONE | `go build ./...`、`--help`、`--version` 通过 |
| P1 | 数据模型、Scope、错误类型、调度与报告层 | DONE | JSON schema 1.1、覆盖/退出码测试通过 |
| P2 | Linux 主机与服务元数据采集 | DONE | host/systemd/proc fixture、无 proc 降级测试通过 |
| P3 | 规则加载、校验、路径匹配、首批规则 | DONE | 内嵌 30 规则、外部冲突/覆盖/恶意字段测试通过 |
| P4 | 软件包采集、软件身份与状态关联 | DONE | dpkg status、RPM 固定参数、无包管理器降级测试通过 |
| P5 | 授权目录遍历、资源预算、排除规则、路径去重 | DONE | 深度、预算、超时、FIFO、symlink、越界测试通过 |
| P6 | 证据关联、状态与置信度、完整 30 项规则 | DONE | 30 规则各正向/负向 fixture；不误标 active 测试通过 |
| P7 | 集成测试、构建脚本、文档、示例报告 | DONE | amd64 执行验证；arm64 交叉构建；文档与产物齐全 |
| P8（后续） | 更多规则、Windows/macOS、配置关系、安全基线 | DEFERRED | 按计划不进入 MVP，不扩大数据范围 |
| v0.2 | 终端去 evidence、环境变量、隐藏文件、可选敏感值提取 | DONE | 新增单元/集成测试、race、schema 1.1 |
| v0.2.1 | 环境变量终端过滤、敏感高亮、ANSI 颜色 | DONE | 颜色开关、仅敏感环境行输出测试通过 |
| v0.3.0 | Windows amd64/arm64 构建、主机/服务/进程、规则平台过滤 | DONE | Windows amd64/arm64 交叉构建；PE32+ 检查通过 |
| v0.3.1 | 修复 Windows /etc 模式规则校验 | DONE | 跨平台 CleanPattern 回归测试通过 |

## 任务记录

### P0 - 项目初始化
- 状态：DONE
- 变更文件：`go.mod`、`go.sum`、`vendor/`、`cmd/hostrecon/main.go`、`README.md`、`TASKS.md`、`PLAN.md`（链接）
- 测试命令：`go version`；`go build ./...`；`go run ./cmd/hostrecon --help`；`go run ./cmd/hostrecon --version`
- 测试结果：Go 1.26.7 linux/amd64；构建成功；help/version 退出码 0。
- 未解决问题：无。
- 后续依赖：P1。

### P1 - 数据模型、Scope、错误类型、调度与报告层
- 状态：DONE
- 变更文件：`internal/model/{model,scope,errors}.go`、`internal/output/{json,terminal}.go`、`internal/app/app.go`
- 测试命令：`go test ./internal/output ./internal/app -count=1`
- 测试结果：JSON 可解析且重复输出稳定；空数组为 `[]`；配置字段可空/未知语义正确；退出码 0/1/2/3 覆盖；输出文件 `O_EXCL` + `0600`；部分报告可解析。
- 未解决问题：无。
- 后续依赖：P2、P5。

### P2 - Linux 主机与服务元数据采集
- 状态：DONE
- 变更文件：`internal/collector/{collector,host,services}.go`、`internal/platform/linux/platform.go`
- 测试命令：`go test ./internal/collector -count=1 -v`
- 测试结果：os-release/kernel/hostname fixture、systemd 运行单元、`/proc` comm/exe 去重通过；无 `/proc` 时降级并警告；测试断言不读取/不输出完整 cmdline；真实本机 quick 模式因普通用户无法读取 `/etc/redis/redis.conf` 返回退出码 3 与 `permission_limited`，JSON 仍有效。
- 未解决问题：无 systemd 的真实发行版仅由 fixture 覆盖，未在对应实机验证。
- 后续依赖：P4、P6。

### P3 - 规则引擎与首批规则
- 状态：DONE
- 变更文件：`internal/rules/{rule,loader}.go`、`internal/rules/builtin/*.yaml`、`examples/rules/custom-example.yaml`、`docs/rules.md`
- 测试命令：`go test ./internal/rules -count=1 -v`；`hostrecon --list-rules`；`hostrecon --validate-rules`
- 测试结果：30 条内嵌规则唯一且可加载；五类齐全；外部规则加载、ID 冲突、显式覆盖、未知字段、多文档、递归 glob、路径穿越、敏感路径均被正确处理；示例外部规则加载为 31 条。
- 未解决问题：规则模式展开限制为每模式 256、全局 4096，未声明为全目录无限匹配。
- 后续依赖：P6。

### P4 - 软件包采集与软件身份
- 状态：DONE
- 变更文件：`internal/collector/packages.go`、`internal/discovery/engine.go`、`docs/architecture.md`
- 测试命令：`go test ./internal/collector ./internal/discovery -count=1 -v`
- 测试结果：dpkg status 解析、conffile 过滤、未安装包忽略、RPM 固定参数查询通过；无包管理器时模块降级；MySQL/MariaDB 共享路径仍为独立实例；已装未运行标为 `installed`。
- 未解决问题：RPM 仅在真实根目录启用命令回退；arm64/RPM 目标未实机验证。
- 后续依赖：P6。

### P5 - 受限目录扫描与资源预算
- 状态：DONE
- 变更文件：`internal/fsutil/{path,walk,glob}.go`、`internal/discovery/engine.go`
- 测试命令：`go test ./internal/fsutil ./internal/discovery -count=1 -v`；`./scripts/perf.sh`
- 测试结果：深度上限、共享条目预算、context 取消、权限不足、FIFO/设备跳过、symlink 循环、最终 symlink、父目录越界、symlink 扫描根、敏感目录/文件排除、glob 越界限制均通过。20k/100k fixture 性能与 RSS 达标，详见 `docs/performance.md`。
- 未解决问题：冷缓存未验证（非特权环境不修改系统缓存）。
- 后续依赖：P6、P7。

### P6 - 证据关联、状态与置信度、完整规则库
- 状态：DONE
- 变更文件：`internal/discovery/engine.go`、`internal/rules/builtin/*.yaml`、`internal/model/model.go`
- 测试命令：`go test ./internal/discovery -count=1 -v`；`go test ./internal/app -count=1 -v`
- 测试结果：30 条规则逐条正向/负向 fixture 通过；默认路径存在仅为 `candidate` 65；运行证据 + 已知路径为 `active` 95；包 conffile 未运行为 `installed` 75；显式目录非标准路径即使运行仍为 `candidate` 40；多证据去重保留；MySQL/MariaDB 不合并并发出歧义警告；模拟秘密标记不出现在 stdout/stderr/JSON。
- 未解决问题：`active` 为启发式，不解析配置引用关系；该限制已写入 README 与架构文档。
- 后续依赖：P7。

### P7 - 集成测试、构建、文档与交付
- 状态：DONE
- 变更文件：`tests/integration/integration_test.go`、`scripts/{test,build,perf,perf_runner}.*`、`README.md`、`docs/*`、`examples/report.json`、`testdata/*`、`dist/*`
- 测试命令：`./scripts/test.sh`；`./scripts/build.sh`；`./scripts/perf.sh`；`go test ./... -coverprofile=/tmp/cover.out`
- 测试结果：
  - `gofmt -l cmd internal tests`：无输出。
  - `go vet ./...`：退出码 0。
  - `go test ./... -count=1`：退出码 0。
  - `go test -race ./... -count=1`：退出码 0，无 race 报告。
  - 集成测试：真实二进制构建、`--version`、`--validate-rules`、限定目录 JSON 扫描通过。
  - 覆盖率：语句总覆盖率 75.8%（app 84.5%、collector 81.1%、discovery 80.0%、output 80.8%、rules 75.7%、secret 80.4%、fsutil 72.2%、platform/linux 54.5%）。
  - 构建：`dist/hostrecon-linux-amd64` 实际执行成功；`dist/hostrecon-linux-arm64` 交叉构建成功但未执行。
  - 真实本机 quick：退出码 3、`complete=false`、`permission_limited`，报告有效且耗时约 0.02s。
- 未解决问题：
  1. arm64 未在实机/qemu 执行，不能宣称实机兼容。
  2. 冷缓存、数万计真实软件包/大目录的真实发行版矩阵未验证。
  3. Windows/macOS、386、ARMv5/ARMv7 按计划不在 MVP。
  4. 配置引用关系、安全基线、漏洞匹配按计划为后续模块。
- 后续依赖：无（MVP 完成）。

## 自主技术决策

1. 规则格式采用 YAML（`go.yaml.in/yaml/v3 v3.0.5`，已 vendored），运行时完全离线；内置规则通过 `go:embed` 打包，外部规则使用严格已知字段解析。
2. 使用纯 Go 读取 `/etc/os-release`、`/proc`、dpkg status 与 systemd 元数据；RPM 使用固定参数、独立参数的本地命令，不经过 shell。
3. 内置规则同时保留绝对默认路径与 `config_filenames`；后者只用于用户显式授权的 `--scan-dir` 候选识别，避免默认扩大扫描范围。
4. `quick` 不执行软件包采集和目录递归；`standard/deep` 可使用用户显式目录。`--scan-dir` 需配合 `standard` 或 `deep`。
5. 输出文件使用 `O_EXCL` 和 `0600`；写入失败会删除本次独占创建的部分文件；不提供隐式覆盖。
6. 未知版本输出 `null`；未知可读性输出 `null`；配置路径存在本身不会产生 `active`。
7. 为限制大目录扫描的内存峰值，未设置 `GOGC` 时进程将 GC 目标设为 50%；操作员显式设置的 `GOGC` 优先。
8. JSON 采用流式输出，避免 100,000 条未关联候选在编码阶段复制整份文档；实测峰值 RSS 69,132 KiB。
9. 默认目录范围仅为已知路径与 `/etc`、`/usr/local/etc` 等固定根；`/opt`、`/usr/local` 只做规则给出的精确路径检查，不默认递归。
10. 规则中的敏感路径按每个路径组件校验；`.ssh`、`private`、`credentials`、密钥、备份、数据库/日志类路径被拒绝。

## 交付清单核对

- [x] 完整 Go 源代码及依赖清单（`go.mod`、`go.sum`、`vendor/`）。
- [x] 30 项声明式软件规则与规则格式文档。
- [x] CLI、终端/JSON 输出、JSON schema 文档与机器可读 schema。
- [x] 单元测试、隔离集成测试与可重复 fixture。
- [x] Linux amd64/arm64 构建脚本与二进制产物。
- [x] `README.md`：安装、使用、模式、限制、授权要求、故障处理。
- [x] `TASKS.md`：阶段状态、测试结果、未完成任务。
- [x] `examples/report.json`：合成样例报告。
- [x] 测试记录：命令、退出状态、性能条件、兼容性结论（`docs/performance.md`）。
- [x] 已知限制：权限、非标准路径边界、容器与发行版覆盖。

## v0.2.0 变更记录（2026-12-08）

### 任务：终端输出去除 evidence
- 状态：DONE
- 变更文件：`internal/output/terminal.go`、`internal/output/output_test.go`
- 测试命令：`go test ./internal/output -count=1`
- 测试结果：终端不再包含 evidence 文本；JSON evidence 保持不变。
- 未解决问题：无。

### 任务：环境变量采集
- 状态：DONE
- 变更文件：`internal/collector/{collector,env}.go`、`internal/discovery/engine.go`、`internal/app/app.go`、`internal/model/model.go`
- 测试命令：`go test ./internal/collector ./internal/discovery ./internal/app -count=1`
- 测试结果：
  - 当前进程与规则匹配进程的 `/proc/<pid>/environ` 可采集。
  - 敏感变量默认 `value=null`；`--reveal-env` 才输出明文。
  - 不读取 cmdline；变量数上限 4096。
  - `--no-env` 与 `--reveal-env` 同时使用返回退出码 2。
- 未解决问题：无。

### 任务：隐藏文件搜索
- 状态：DONE
- 变更文件：`internal/fsutil/{path,walk}.go`、`internal/discovery/engine.go`、`internal/app/app.go`
- 测试命令：`go test ./internal/fsutil ./internal/discovery ./internal/app -count=1`
- 测试结果：
  - 默认发现 dotfile 配置候选；`--no-hidden` 可关闭。
  - 凭证、私钥、备份、数据库、日志仍排除。
  - 跳过的路径写入 `excluded_paths`。
  - `--no-hidden` 可关闭默认隐藏候选；quick 模式无目录遍历，默认不产生隐藏候选。
- 未解决问题：无。

### 任务：可选敏感配置值提取
- 状态：DONE
- 变更文件：`internal/secret/secret.go`、`internal/discovery/engine.go`、`internal/app/app.go`、`internal/model/model.go`
- 测试命令：`go test ./internal/secret ./internal/discovery ./internal/app ./tests/integration -count=1`
- 测试结果：
  - 默认不读取配置正文；`--allow-sensitive` 仅提取 key/password/token 类值、URL 内嵌凭据与私钥块起始行。
  - 限制：2,000 文件、256 KiB/文件、1,024 字节/值、500 findings；超限写入 limits。
  - 不跟随符号链接；仅读取 `check_status=ok` 且 `readable=true` 的已发现路径。
  - 目标过滤时敏感 finding 同步过滤。
- 未解决问题：无。

### v0.2.0 验证汇总
- `./scripts/test.sh`：通过（格式、vet、普通测试、race、集成测试）。
- `go test ./... -count=1`：全部通过。
- `go test -race ./... -count=1`：全部通过。
- 新增集成测试：`TestNewOptInFeatures`，覆盖默认关闭、隐藏文件、敏感值、`--reveal-env` 参数约束。
- 版本：0.2.0；JSON schema：1.1。
- 构建：`dist/hostrecon-linux-amd64` 实际执行 `--version` 成功；arm64 交叉构建成功但未实机执行。
- 发布资产哈希：
  - amd64 `885e3097958bc99b201913a1a577e53b3e516ce1748a86732a000ebe5aeba84b`
  - arm64 `abaa7a04ef3fa3420197785d101826a316732e64c2020bef82e9bc5b2457e67c`
- 终端 evidence 检查：`grep -c evidence` 为 0。
- 默认行为验证：环境变量默认采集（敏感值掩码），隐藏配置候选默认发现；`--no-env` / `--no-hidden` 可关闭；未使用 `--allow-sensitive` 时配置敏感值不外泄。

## v0.2.1 变更记录（2026-12-09）

### 任务：环境变量终端只打印敏感行
- 状态：DONE
- 变更文件：`internal/output/terminal.go`、`internal/output/output_test.go`、`internal/app/app_test.go`
- 测试命令：`go test ./internal/output ./internal/app -count=1`
- 测试结果：终端仅输出 `Sensitive environment` 行；普通环境变量（如 `HOME`、`PUBLIC_HOST`）不打印，但 JSON `environment` 仍保留完整采集数据。
- 未解决问题：无。

### 任务：彩色终端与敏感高亮
- 状态：DONE
- 变更文件：`internal/output/terminal.go`、`internal/app/app.go`、`README.md`
- 新增参数：`--color auto|always|never`，默认 `auto`。
- 测试命令：`go test ./internal/output ./internal/app -count=1`
- 测试结果：
  - `--color=always` 输出 ANSI 颜色；`--color=never` 不输出 ANSI。
  - JSON 与 `-o` 文件输出不着色。
  - 敏感环境变量名/值、敏感 finding 使用亮红粗体；标题、状态、覆盖模块使用不同颜色。
  - 非法颜色值返回退出码 2。
- 未解决问题：无。

### v0.2.1 验证汇总
- `./scripts/test.sh`：通过。
- `go test ./... -count=1`：全部通过。
- `go test -race ./... -count=1`：全部通过。
- 覆盖率：语句总覆盖率 75.7%（app 85.2%、collector 81.1%、discovery 80.0%、output 76.8%、rules 75.7%、secret 80.4%、fsutil 72.2%、platform/linux 54.5%）。
- 构建：
  - amd64 `6e403142dafa0f2638a6bc2e6b10923d09b737075728d6d1d100a910ec5c9305`
  - arm64 `f3236423684595b8d516714965ec63c3b7d1ab673a0cbfcabb033f9ef902cc0f`
- 终端 evidence 仍不打印；颜色只用于 table 输出。

## v0.3.0 Windows 支持记录（2026-12-09）

### 任务：平台适配层
- 状态：DONE
- 变更文件：`internal/fsutil/{access,device,root,hidden}_*.go`、`internal/platform/detect.go`、`internal/collector/host_windows.go`、`internal/collector/services_windows.go`
- 测试命令：`go test ./internal/fsutil ./internal/platform ./internal/collector -count=1`
- 测试结果：Linux 测试通过；Windows 交叉构建通过。
- 未解决问题：Windows 卷边界检测未实现。

### 任务：Windows 主机/服务/进程
- 状态：DONE
- 变更文件：`internal/collector/host_windows.go`、`internal/collector/services_windows.go`、`internal/collector/services_windows_parse.go`
- 测试命令：`go test ./internal/collector -count=1`
- 测试结果：`sc.exe` / `tasklist.exe` 输出解析单元测试通过；Windows 交叉构建通过。
- 未解决问题：Windows 进程可执行路径未采集；未在 Windows 实机执行。

### 任务：Windows 规则与路径
- 状态：DONE
- 变更文件：`internal/rules/rule.go`、`internal/discovery/engine.go`、`internal/fsutil/path.go`
- 测试命令：`go test ./internal/rules ./internal/discovery ./internal/fsutil -count=1`
- 测试结果：
  - `platforms: [windows]` 可加载。
  - 规则按 `runtime.GOOS` 过滤。
  - Windows 绝对路径、Windows 模式、`.exe` 进程名测试通过。
  - Windows 隐藏属性、配置扩展名和系统目录排除已实现。
- 未解决问题：Windows 内置规则集尚未补充；当前使用外部 Windows 规则与显式目录扫描。

### v0.3.0 构建
- `./scripts/test.sh`：通过；语句总覆盖率 75.3%。
- `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor ./...`：通过。
- `./scripts/build.sh`：通过。
- 产物与 SHA-256：
  - `dist/hostrecon-linux-amd64`：`3cb627e01dfaae57bbc29f66e8f064bdb9c3352f10246e2a7068a55220fad0fb`
  - `dist/hostrecon-linux-arm64`：`f1dee2df5659fb0d70ca7e5f546935d2bef69e69efcbfeee96aeef89ee852556`
  - `dist/hostrecon-windows-amd64.exe`：`7bf0299d20aafe8d66361d9b7ec999966cf3f296aac4c398e277864483c82933`
  - `dist/hostrecon-windows-arm64.exe`：`86e71431aae563d67255d9c0c4d20c2df5fb688ac70e44aa1bed7b7a16c39037`
- Windows 产物经 `file` 确认为 PE32+；未在 Windows 实机执行。

## v0.3.1 修复记录（2026-12-21）

- 问题：Windows 上启动时，内置 Apache 规则的 `/etc/apache2/conf-enabled/*.conf` 被 `filepath.IsAbs` 判为非绝对路径。
- 修复：`internal/fsutil/walk.go::CleanPattern` 不再依赖宿主 OS 的 `filepath.IsAbs`，支持 Unix、Windows 盘符与 UNC 绝对模式。
- 测试：新增 `TestCleanPatternPortableAbsolutePaths`，覆盖 `/etc/...`、`C:\...`、`C:/...`、UNC 及非法相对/递归/穿越模式。
- Windows 交叉构建通过；Windows 实机复验待用户在目标环境执行。
- 构建产物 SHA-256：
  - `linux/amd64`：`0fa78c93ccc0a101e54396e8ca9376a6674f2d5ec6b8e50f1b6a5937def38b73`
  - `linux/arm64`：`9c3e9c26153fcbebbb8e74d869be49c1857c01f4591cf78efbbac16816ea3c00`
  - `windows/amd64`：`f8dbc3302ca5ec9dc58c6072ea2647f9ebca84887d182727cc05ad8717f50fe2`
  - `windows/arm64`：`8ed0a604a2c50723ab1ca8fca90f2bb5739dd3edde3860a224579408627f7dc5`
