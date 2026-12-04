# HostRecon 主机资产与配置文件发现工具 — 智能体开发执行计划

> 文档版本：v1.0  
> 文档用途：作为编码智能体的项目任务书、实施规范和验收依据。  
> 项目状态：待开发；本文所列接口、性能指标及输出均为设计要求，不代表已有实现或实测结果。

## 1. 项目目标与范围

开发一套可在获得授权的主机上本地运行的、离线可用的主机资产与配置文件发现工具。重点解决常见服务配置位置不统一、源码安装与软件包安装路径不同、自定义应用配置难以定位等问题。

核心交付不是简单的文件名列表，而是结构化的 **软件实例 — 服务 — 安装位置 — 配置文件 — 发现依据** 关联关系。

### 1.1 第一版（MVP）

- 项目名称：HostRecon；命令行程序名：`hostrecon`。
- 开发语言：Go，优先纯 Go，尽量减少外部依赖。
- 优先支持 Linux amd64、arm64；386、ARMv5/ARMv7 和 Windows、macOS 放在后续版本，老内核兼容性须实测后才能宣称支持。
- 支持普通用户运行，不要求 root，不自动提权；受权限限制的项目明确标记。
- 默认离线、只读、单主机运行，不启动监听服务，不向外部发送数据。
- 识别操作系统、软件包、运行服务及配置文件路径，区分正在运行与已安装但未运行的软件。
- 提供内嵌规则库、外部规则加载、限定目录扫描、终端与 JSON 输出。
- 首批支持至少 30 个常用软件规则（见第 6 节）。

### 1.2 暂不实现

不开发远程主机扫描、远程执行、凭据收集、秘密文件搜索、环境变量值采集、持久化、隐蔽运行或权限绕过功能。不默认抓取完整配置内容、完整命令行、日志正文、数据库内容、用户目录中的私人文件。漏洞匹配和安全基线分析作为后续独立模块，不能阻塞 MVP。

## 2. 给编码智能体的执行指令

你是本项目的开发智能体。以本文件为任务规范，在用户授权的项目工作区内完成代码实现、测试、构建和文档更新。

1. 开始前检查当前仓库、Go 工具链、现有文件和测试；不要覆盖无关文件。如为空仓库则初始化项目。
2. 将第 10 节任务拆为可独立验收的工作项，记录在 `TASKS.md`；按依赖关系执行，优先形成最小可运行闭环。
3. 每完成一个工作项，执行相关单元测试，更新 `TASKS.md`，记录已实现能力、测试结果及未解决问题。
4. 不因遇到某个发行版、权限或工具缺失而终止整个扫描。实现模块级降级并报告实际覆盖范围。
5. 不以虚构测试、硬编码样例输出或无条件成功返回代替功能实现。未经验证的能力标记为未验证。
6. 对外部依赖选择、接口变更或规格缺口，优先采用本文件默认值并记录决策；若会扩大采集范围或涉及敏感数据，则不得自行扩大范围。
7. 测试仅使用自建 fixture、容器或用户明确授权的环境，不使用真实生产秘密。不得自动安装软件、修改系统服务或配置。
8. 最终交付源代码、规则库、测试、构建脚本、README、示例报告、测试结果和二进制构建产物（能够构建的目标）。

## 3. 总体架构

```mermaid
flowchart TD
    A[CLI / 参数与范围校验] --> B[运行环境识别]
    B --> C[任务调度与资源预算]
    C --> D1[主机信息采集器]
    C --> D2[服务与进程元数据采集器]
    C --> D3[软件包采集器]
    C --> D4[限定目录扫描器]
    C --> R[内置与外部规则库]
    D1 --> E[资产关联与配置发现引擎]
    D2 --> E
    D3 --> E
    D4 --> E
    R --> E
    E --> F[路径验证 / 去重 / 依据评估]
    F --> G[报告模型与覆盖情况]
    G --> H1[终端输出]
    G --> H2[JSON 输出]
```

原则：采集器不直接输出报告；规则不执行任意脚本；发现引擎不依赖终端展示方式；平台差异封装在平台层；输出层只消费经过字段白名单处理的数据模型。

### 3.1 目录结构

```text
hostrecon/
├── cmd/hostrecon/main.go
├── internal/
│   ├── app/              # 应用入口、任务编排
│   ├── model/            # 报告及数据模型
│   ├── collector/        # 主机、服务、进程、软件包采集
│   ├── discovery/        # 匹配、候选路径、关联与评估
│   ├── rules/            # 规则加载、校验、内嵌资源
│   ├── platform/linux/   # Linux 平台适配
│   ├── fsutil/           # 范围受限的路径检查与遍历
│   ├── output/           # terminal / JSON
│   └── testutil/         # fixture、模拟接口
├── testdata/             # 合成的主机目录、样例配置路径
├── tests/integration/    # 授权本地或隔离容器集成测试
├── scripts/build.sh
├── docs/
│   ├── rules.md
│   ├── schema.md
│   └── architecture.md
├── examples/report.json
├── PLAN.md
├── TASKS.md
├── README.md
├── go.mod
└── go.sum                # 有外部依赖时提交
```

内置规则文件放在 `internal/rules/builtin/`，确保能够通过 Go embed 机制直接打包；如需单独导出规则，提供命令或构建脚本，不维护两套彼此漂移的规则源。

## 4. 核心模块与职责

| 模块 | 输入 | 输出与要求 |
|---|---|---|
| CLI | 用户参数 | 校验模式、目录范围、预算、输出路径；非法参数明确报错 |
| 主机采集器 | 当前主机 | OS、发行版、内核、架构、主机名（可禁用） |
| 服务/进程采集器 | 本地公开的系统管理元数据 | 服务名称、状态、可执行路径及允许范围内的配置路径证据；不保存原始参数或环境 |
| 软件包采集器 | 本地包管理元数据 | 软件包名称、版本、登记的普通服务配置路径 |
| 规则引擎 | 内嵌与外部规则 | 已验证规则、软件候选、默认配置候选 |
| 文件扫描器 | 明确允许的目录及预算 | 符合规则的普通配置文件路径、类型及元数据，不读取文件正文 |
| 关联引擎 | 各类证据 | 合并软件实例与配置候选，保留多来源、状态与置信度 |
| 输出模块 | 标准报告 | 人类可读终端报告、稳定 JSON schema、覆盖范围与错误摘要 |

建议接口（设计示意，可按 Go 工程实际调整）：

```go
// 所有采集器服从 context 的取消和超时机制。
type Collector interface {
    Name() string
    Collect(ctx context.Context, scope Scope) (EvidenceBatch, error)
}

type DiscoveryEngine interface {
    Discover(ctx context.Context, input EvidenceBatch, rules []Rule, scope Scope) (DiscoveryResult, error)
}

type Reporter interface {
    Write(w io.Writer, report Report) error
}
```

`Scope` 统一定义授权目录、资源上限、排除项和采集模式。禁止每个模块自行扩大范围。`EvidenceBatch` 只能承载允许输出的结构化字段，不能包含原始配置正文或完整进程命令行。

## 5. 配置发现策略

按从低成本到高成本的顺序执行，支持多个证据来源联合确认。

| 顺序 | 策略 | 说明 |
|---|---|---|
| 1 | 已知路径规则 | 根据软件类型和发行版匹配公开的常见服务配置位置，检查存在性 |
| 2 | 系统服务元数据 | 使用本地服务管理器提供的信息关联软件与配置，保留来源 |
| 3 | 软件包清单 | 从本地包管理元数据发现已安装但未运行的软件及登记的配置文件 |
| 4 | 实例关联 | 对软件管理接口中明确声明且在授权范围内的配置路径进行关联和验证 |
| 5 | 受限目录扫描 | 在用户允许的应用目录内发现非标准路径的普通配置候选 |

### 5.1 路径处理

- 统一绝对路径规范、平台路径分隔符与大小写处理；记录展示路径及必要的规范化路径。
- 检查候选是否存在、是否为普通文件、是否位于授权根目录；不打开文件正文进行验证。
- 默认不递归跟随符号链接，不跨挂载点；需要处理已知配置符号链接时，先验证最终目标仍位于允许范围内，否则记录跳过原因。
- 区分文件不存在、权限不足、类型不符、范围外、未检查五种情况，不能将失败统一当作不存在。
- 对不明确的软件归属保留为未关联候选，不进行强制归类。
- 同一路径多次发现时合并证据，但保留其与多个软件实例的关联。
- 不将备份或示例配置直接视为实际生效配置。

### 5.2 状态与置信度

| 状态 | 语义 |
|---|---|
| `active` | 有可靠的当前运行实例证据表明该配置路径被采用；不保证磁盘内容等同于内存中的生效内容 |
| `referenced` | 被受支持的软件管理元数据明确引用，但尚未确认实际生效 |
| `installed` | 本地软件包登记的配置文件 |
| `candidate` | 规则或有限扫描匹配的候选文件 |
| `unknown` | 证据不足，无法判定状态 |

置信度为可解释的启发式等级，不是概率。建议初始评分：明确运行实例证据 95、服务声明 85、包登记 75、默认规则匹配 65、文件名匹配 40。多个证据保留并以最强有效证据为基础评估，不无条件累加至 100。路径存在本身不是 `active` 的充分条件；冲突证据应产生警告并降低确定性。

## 6. 软件规则库

### 6.1 格式规范

MVP 使用 YAML 或 JSON 声明式规则，建议 YAML 便于维护；依赖选择须在 README 中说明。规则不能携带 shell 命令、脚本、网络请求或自定义执行表达式。

以 Nginx 为例：

```yaml
schema_version: 1
id: nginx
name: Nginx
category: web_server
platforms: [linux]
service_names: [nginx, nginx.service]
package_names: [nginx, nginx-core, nginx-full]
process_names: [nginx]
default_configs:
  - /etc/nginx/nginx.conf
  - /usr/local/nginx/conf/nginx.conf
  - /opt/nginx/conf/nginx.conf
config_patterns:
  - /etc/nginx/conf.d/*.conf
  - /etc/nginx/sites-enabled/*
```

规则加载要求：

- `id` 唯一，`schema_version` 必须受支持；必填字段、类别及平台枚举校验。
- 对外部规则限制文件体积、规则总量、模式展开数量；拒绝目录越界和不可控递归模式。
- 内置规则与外部规则发生 ID 冲突时默认报错；仅在用户明确允许覆盖时替换，并在报告记录规则来源。
- `--list-rules` 显示实际成功加载的规则；`--validate-rules` 仅校验，不扫描主机。
- 每条规则至少有一个正向 fixture 和一个误报/不存在 fixture，测试不依赖开发机实际装有该软件。

### 6.2 首批规则清单（30 项）

| 类别 | 软件 | 公开的典型配置位置（示例，非穷举） |
|---|---|---|
| Web | Apache HTTP Server | `/etc/apache2/apache2.conf`；`/etc/httpd/conf/httpd.conf` |
| Web | Nginx | `/etc/nginx/nginx.conf` |
| Web | Caddy | `/etc/caddy/Caddyfile` |
| Web | Lighttpd | `/etc/lighttpd/lighttpd.conf` |
| Web | HAProxy | `/etc/haproxy/haproxy.cfg` |
| Web | Tomcat | `/etc/tomcat*/server.xml` |
| Web | PHP-FPM | `/etc/php/*/fpm/php-fpm.conf` |
| Web | Traefik | `/etc/traefik/traefik.yml` |
| 数据库 | MySQL | `/etc/mysql/my.cnf` |
| 数据库 | MariaDB | `/etc/my.cnf`（需结合软件身份区分 MySQL） |
| 数据库 | PostgreSQL | `/etc/postgresql/*/main/postgresql.conf` |
| 数据库 | Redis | `/etc/redis/redis.conf` |
| 数据库 | MongoDB | `/etc/mongod.conf` |
| 数据库 | Memcached | `/etc/memcached.conf` |
| 中间件 | Kafka | 授权安装目录下 `config/server.properties` |
| 中间件 | ZooKeeper | 授权安装目录下 `conf/zoo.cfg` |
| 中间件 | RabbitMQ | `/etc/rabbitmq/rabbitmq.conf` |
| 中间件 | Nacos | 授权安装目录下 `conf/application.properties` |
| 中间件 | Elasticsearch | `/etc/elasticsearch/elasticsearch.yml` |
| 中间件 | Logstash | `/etc/logstash/logstash.yml` |
| 中间件 | Kibana | `/etc/kibana/kibana.yml` |
| 中间件 | Prometheus | `/etc/prometheus/prometheus.yml` |
| 中间件 | Grafana | `/etc/grafana/grafana.ini` |
| 系统 | OpenSSH Server | `/etc/ssh/sshd_config` |
| 系统 | Samba | `/etc/samba/smb.conf` |
| 系统 | Supervisor | `/etc/supervisor/supervisord.conf` |
| 系统 | rsyslog | `/etc/rsyslog.conf` |
| 系统 | chrony | `/etc/chrony/chrony.conf`；`/etc/chrony.conf` |
| 容器 | Docker Engine | `/etc/docker/daemon.json` |
| 容器 | containerd | `/etc/containerd/config.toml` |

路径是规则开发的起始示例；各发行版、版本和安装方式可能不同。未检查的路径不得报告为已存在。配置路径发现只允许普通服务配置文件，不包含认证材料、私钥、令牌文件、凭据存储、个人配置或数据库文件。

## 7. CLI 与资源控制

### 7.1 命令接口（拟实现）

```text
hostrecon --help
hostrecon --version
hostrecon --mode quick
hostrecon --mode standard --format json -o report.json
hostrecon --config-only --target nginx
hostrecon --mode deep --scan-dir /opt/approved-app --depth 5 --timeout 60s
hostrecon --list-rules
hostrecon --validate-rules --rules ./approved-rules
```

| 参数 | 默认值 | 含义 |
|---|---|---|
| `--mode` | `quick` | quick / standard / deep |
| `--config-only` | false | 只展示软件和配置相关字段，保留必要的覆盖信息 |
| `--target` | 无 | 按规则 ID 过滤软件 |
| `--scan-dir` | 无 | 显式授权的附加应用目录，可重复 |
| `--depth` | 4 | 目录遍历深度上限 |
| `--timeout` | 按模式 | 总运行超时，接受 Go duration 格式 |
| `--max-files` | 按模式 | 最大访问目录条目数（含文件及目录，计数定义固定） |
| `--workers` | 4 | 最大并发工作数 |
| `--format` | `table` | table / json |
| `-o, --output` | stdout | 输出文件，默认不覆盖已有文件 |
| `--rules` | 无 | 外部规则目录 |
| `--list-rules` | false | 列出规则后退出 |
| `--validate-rules` | false | 校验规则后退出 |
| `--no-hostname` | false | 不采集和输出主机名 |
| `--version` | false | 显示版本 |

### 7.2 模式设计

| 模式 | 采集范围 | 默认超时 | 遍历条目上限 |
|---|---|---:|---:|
| quick | 已知配置路径、服务元数据、基础主机信息 | 5s | 不做通用递归扫描 |
| standard | quick + 软件包元数据、限定目录候选匹配 | 30s | 20,000 |
| deep | standard + 用户明确指定的附加应用目录 | 120s | 100,000 |

这些是默认资源预算，而不是承诺的完成耗时。超出预算时返回已完成结果并标识不完整。quick 可以使用规则中有限的通配模式，但必须受独立展开预算限制。

默认目录范围建议为 `/etc` 中受支持的软件配置位置及已知规则的普通应用配置路径；standard 不默认递归扫描整个 `/etc` 或 `/`。额外应用目录由用户通过 `--scan-dir` 指定。排除虚拟文件系统、设备目录、用户私人目录、凭据存储、备份目录和不受支持的挂载目标；即使外部规则匹配也不能突破这些排除项。使用目录根白名单与文件类型白名单，不依赖后缀黑名单作为唯一保护。

### 7.3 退出码

- `0`：扫描在指定范围和预算内完成；允许存在正常的未命中规则。
- `1`：致命错误，无法生成有效报告。
- `2`：参数或规则非法。
- `3`：部分完成，例如超时、权限受限、模块不可用或预算耗尽；应尽量生成有效报告。

## 8. 输出模型

JSON schema 自 `1.0` 起版本化，字段命名使用 snake_case。主机信息、软件实例、配置文件、证据和覆盖情况应有独立结构。示例（合成数据）：

```json
{
  "schema_version": "1.0",
  "tool_version": "0.1.0",
  "mode": "quick",
  "complete": true,
  "host": {
    "os": "linux",
    "distribution": "Ubuntu",
    "architecture": "amd64"
  },
  "software": [
    {
      "instance_id": "nginx:default",
      "rule_id": "nginx",
      "name": "Nginx",
      "category": "web_server",
      "version": null,
      "runtime_status": "running",
      "executable": "/usr/sbin/nginx",
      "service_names": ["nginx.service"],
      "config_files": [
        {
          "path": "/etc/nginx/nginx.conf",
          "exists": true,
          "readable": true,
          "permissions": "0644",
          "status": "candidate",
          "confidence": 65,
          "evidence": [
            {"type": "default_rule", "rule_id": "nginx"}
          ]
        }
      ]
    }
  ],
  "unassociated_configs": [],
  "coverage": {
    "collectors": [
      {"name": "host", "status": "completed"},
      {"name": "services", "status": "completed"},
      {"name": "rules", "status": "completed"},
      {"name": "packages", "status": "skipped", "reason": "quick_mode"}
    ],
    "limits_hit": [],
    "warnings": []
  }
}
```

说明：`complete` 指用户选择的模式及范围完成情况，不代表已经发现主机的所有配置。未知版本使用 `null`，未知状态使用 `unknown`，不可读与不存在不能混淆。权限字段表示文件模式；`readable` 是当前执行身份下的可读性判断，无法可靠判断时使用 `null`。证据不保存原始命令行或原始文件内容。

终端报告建议按软件分组展示路径、状态、证据与置信度；JSON 输出用于后续程序处理。标准输出只写所选报告，诊断写 stderr，保证 JSON 可直接解析。输出文件采用独占创建或明确覆盖策略，并限制默认文件权限（Linux 下建议 `0600`）。

## 9. 工程质量、安全与兼容性要求

- 只读运行：不修改目标配置、服务状态、软件包及权限；仅在用户指定的输出位置创建报告。
- 最小数据原则：路径、必要文件元数据和软件身份为主要输出；禁止保存敏感值、完整进程参数、原始配置、环境变量或认证文件内容。
- 本地命令调用如确有必要，使用固定可执行文件及独立参数、上下文超时，不拼接 shell 命令，不执行规则提供的命令。
- 所有遍历受范围、条目数、深度和时间约束；避免符号链接循环及特殊文件阻塞，不读取设备、FIFO 或 socket 内容。
- 结构化错误，禁止在日志中输出原始命令输出、秘密值或未筛选的上下文。
- 并发任务必须支持取消、等待退出，避免 goroutine 泄漏；禁止每个文件启动一个无界任务。
- 同一 fixture 多次运行应得到稳定排序的结果；时间、耗时等动态字段例外。
- 优先支持 Ubuntu/Debian 与 RHEL 系发行版，其他发行版使用能力探测和清晰的降级状态；没有 systemd 或包管理器时仍能使用规则发现。
- 容器默认仅识别当前运行环境，不自动穿透容器隔离、访问宿主机挂载或连接特权容器管理接口。
- 不默认发起网络请求。构建阶段可以使用经许可的依赖下载，运行阶段无需网络。

## 10. 分阶段开发任务

智能体应按阶段推进。每一阶段必须先通过对应验收，再进入依赖该阶段的功能。

| ID | 开发内容 | 交付和验收 |
|---|---|---|
| P0 | 检查仓库、初始化 Go 项目、任务清单、基础 README | `go build ./...` 成功；CLI 可显示 help/version |
| P1 | 数据模型、Scope、错误类型、调度与报告层 | 合成证据可输出合法 JSON；测试覆盖部分结果与退出码 |
| P2 | Linux 基础主机与服务元数据采集 | 有/无 systemd 的 fixture 均可运行；不输出完整命令行 |
| P3 | 规则加载、校验、路径匹配及第一批规则 | 支持内置/外部规则及冲突检测；至少 10 个规则通过测试 |
| P4 | 软件包采集、软件身份及状态关联 | Debian/RPM fixture 通过；缺少包管理器时降级 |
| P5 | 授权目录遍历、资源预算、排除规则、路径去重 | 范围越界、符号链接、深度和超时测试通过 |
| P6 | 证据关联、状态与置信度、完整 30 项规则 | 每项至少正向和负向测试；不误标 active |
| P7 | 集成测试、构建脚本、文档、示例报告 | amd64/arm64 构建；实际执行目标明确；交付清单完整 |
| P8（后续） | 更多规则、Windows/macOS、配置关系解析、安全基线 | 单独提交设计，不扩大 MVP 数据范围 |

### 10.1 智能体任务记录模板

在 `TASKS.md` 中为每个任务记录：

```text
任务：P3 - 规则引擎
状态：TODO / DOING / DONE / BLOCKED
变更文件：
测试命令：
测试结果：
未解决问题：
后续依赖：
```

禁止将 BLOCKED 或未经测试的工作标记 DONE。代码变更与测试结果应可追溯。

## 11. 测试与验收

### 11.1 测试矩阵

| 场景 | 预期结果 |
|---|---|
| Apache 默认配置存在 | 发现正确路径，来源为规则或包清单 |
| Nginx 授权目录内非标准配置 | 发现候选，并标注证据，不因文件名而误报 active |
| 同时安装 MySQL 与 MariaDB | 不单纯依据相同配置文件路径合并软件实例 |
| 软件安装但未运行 | 记录 installed 或相应状态，不报告 running |
| 未安装软件的示例配置残留 | 不凭路径存在判定软件实际运行 |
| 同一路径被多种策略命中 | 结果去重，保留多个证据 |
| 普通用户无法访问目录 | 记录权限受限并返回部分结果 |
| 系统工具缺失 | 模块降级、其他模块继续运行 |
| 符号链接循环与越界链接 | 无死循环、无越界扫描 |
| FIFO、设备文件、特殊挂载 | 跳过，不阻塞 |
| 模式超时或条目预算耗尽 | 及时停止并输出有效部分报告 |
| 外部恶意规则或异常模式 | 校验拒绝，不能执行命令或扩大范围 |
| fixture 中含模拟秘密标记 | 任何 stdout、stderr、JSON 和日志均不含模拟秘密值 |
| 重复运行相同 fixture | 除动态字段外排序和报告一致 |
| JSON 输出和 CLI 参数错误 | JSON 可解析；退出码符合约定 |

### 11.2 建议性能验收目标

在隔离的 Linux 测试环境中记录 CPU、内存、系统版本、已安装软件数、扫描目录条目数及模式。使用冷/热缓存各至少 3 次测试，报告中位数和最大值（如样本扩大后可再报告 P95）。

- quick：典型 fixture 目标不超过 5 秒。
- standard：在 20,000 条目预算下目标不超过 30 秒。
- deep：在 100,000 条目预算下目标不超过 120 秒。
- 资源目标：默认 4 个并发工作者，典型测试 RSS 目标不超过 128 MiB。
- 规则正确性：首批 30 个规则各通过至少一个正向与负向 fixture；fixture 预设的配置路径应全部被正确识别，不能把 fixture 的结果外推为真实环境检出率。

上述为待验证目标；若未达到，记录测试条件和瓶颈，并区分功能验收与性能目标。

### 11.3 构建与测试命令

```bash
go fmt ./...
go vet ./...
go test ./...
go test -race ./...    # 在支持 race detector 的开发环境执行
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/hostrecon-linux-amd64 ./cmd/hostrecon
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/hostrecon-linux-arm64 ./cmd/hostrecon
```

构建脚本须失败即退出，记录编译器版本、目标平台及产物 SHA-256。交叉编译成功不等于目标架构实机运行成功；报告分别记录构建与执行验证状态。根据实际工具链和依赖情况确定并固定支持的 Go 版本。

## 12. 最终交付清单（MVP）

- [ ] 完整 Go 源代码及依赖清单。
- [ ] 至少 30 项声明式软件规则与规则格式文档。
- [ ] 可执行 CLI、终端与 JSON 输出、JSON schema 文档。
- [ ] 单元测试、隔离集成测试与可重复执行的 fixture。
- [ ] Linux amd64、arm64 构建脚本及可生成的二进制产物。
- [ ] `README.md`：安装、使用、模式、限制、授权要求及故障处理。
- [ ] `TASKS.md`：阶段状态、测试结果、未完成任务。
- [ ] `examples/report.json`：标明为合成样例的报告。
- [ ] 测试记录：实际命令、退出状态、性能测试条件及兼容性结论。
- [ ] 已知限制：权限限制、非标准路径识别边界、容器与发行版覆盖范围。

## 13. 后续路线图

v0.2：扩大规则库与未知普通应用配置候选识别，增强证据解释及用户指定目录覆盖；如实现配置引用关系解析，应另行设计路径指令白名单、内容最小化、大小限制和测试，且默认不输出配置正文。

v0.3：适配 Windows/macOS 的本地服务和安装软件元数据；支持更多 Linux 架构及老系统，在真实兼容性测试后发布支持矩阵。

v0.4：增加独立的安全基线、离线版本漏洞匹配与配置变更对比功能，保持路径发现核心模块独立，不将凭据采集作为扩展目标。

**最终验收原则：先保证扫描安全、结果可解释、证据可追溯和工程可维护，再扩大软件覆盖率与平台支持。**
