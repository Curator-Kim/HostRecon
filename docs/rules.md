# HostRecon 规则格式与安全约束

## 1. 格式

MVP 使用 YAML，每文件一条规则，`schema_version` 固定为 `1`。内置规则通过 `go:embed` 打包；外部规则目录只读取直接位于目录中的 `.yaml` / `.yml` 文件，不递归。

```yaml
schema_version: 1
id: custom-app
name: Custom App
category: system
platforms: [linux]
service_names: [custom-app]
package_names: [custom-app, custom-app-*]
process_names: [custom-app]
default_configs:
  - /etc/custom-app/custom.conf
config_patterns:
  - /etc/custom-app/conf.d/*.conf
config_filenames:
  - custom.conf
```

## 2. 字段

| 字段 | 必填 | 约束 |
|---|---|---|
| `schema_version` | 是 | 必须为 `1` |
| `id` | 是 | `^[a-z][a-z0-9_-]{1,63}$`，全局唯一 |
| `name` | 是 | 非空 |
| `category` | 是 | `web_server` / `database` / `middleware` / `system` / `container` |
| `platforms` | 是 | 允许 `linux` / `windows` |
| `service_names` | 否 | 支持 `.service` 后缀归一化和 `*` 模板匹配 |
| `package_names` | 否 | 支持 `*` glob；大小写不敏感 |
| `process_names` | 否 | 匹配 `/proc/<pid>/comm` 或可执行文件 basename，不使用完整命令行 |
| `default_configs` | 否 | 绝对、规范化、无 glob 的已知路径 |
| `config_patterns` | 否 | 绝对、受限 glob；拒绝 `**`、`?`、`[]`、`{}`、`$`、反引号、shell 元字符和 `..` |
| `config_filenames` | 否 | 仅用于显式 `--scan-dir` 中的 basename 关联，不含 `/` |

规则必须至少提供 `default_configs`、`config_patterns`、`config_filenames` 之一。单规则限制：默认路径 ≤128、模式 ≤64、文件名 ≤64；单规则文件 ≤256 KiB；外部文件 ≤200；总规则数 ≤500。

## 3. 拒绝项

加载器使用 YAML 已知字段严格模式，以下内容被拒绝：

- 未知字段，例如 `command`、`script`、`shell`、`exec`。
- 多文档 YAML 文件。
- 相对路径、`/`、`..` 路径穿越。
- 递归 glob、shell 展开、命令替换、危险元字符。
- 凭据/备份/数据库/日志类敏感路径（例如私钥、`.env`、`.bak`、`.sqlite`）。
- 重复规则 ID；默认与内置或前序外部规则冲突即失败。
- 非法平台、类别、服务/包/进程名。

外部规则只有显式传入 `--allow-rule-override` 才能替换已有 ID，替换会记录在 `TASKS.md` 所述测试与 `--validate-rules` 摘要中。

## 4. 加载与发现语义

1. 内置规则先加载，按 ID 排序。
2. 外部规则按文件名排序加载；默认冲突报错。
3. `default_configs` 只在授权精确根 `/etc`、`/usr/local/etc`、`/usr/local`、`/opt` 及用户 `--scan-dir` 内检查。
4. `config_patterns` 只在 `/etc`、`/usr/local/etc` 和显式 `--scan-dir` 内展开；每模式最多 256 个匹配，全局模式展开上限 4096。
5. `config_filenames` 只对 `--scan-dir` 下已通过的普通配置候选生效。
6. 包 conffile 候选总量上限 10,000；超过时记录 `package_conffile_limit` 并返回部分结果。
7. 软件包 conffile 只与匹配该包的规则关联，并限制在 `/etc`、`/usr/local/etc` 或授权扫描目录。
8. 同一路径的多个证据合并；不同规则实例不因共享路径合并。

## 5. 模式与扫描目录

- `--scan-dir` 必须绝对、存在、是目录、非符号链接。
- 拒绝 `/`、`/proc`、`/sys`、`/dev`、`/run`、`/boot`、`/home`、`/root`、`/var/lib`、`/var/log`、`/var/cache` 等。
- 扫描深度 1–64，默认 4。
- 不跟随符号链接、不跨挂载点、不打开文件内容。
- 默认纳入 `.env`、`.hidden.conf` 等 dotfile 配置候选；`--no-hidden` 可关闭。
- 即使启用 `--hidden`，仍跳过 `.ssh`、`.gnupg`、`.git`、`.aws`、`.kube`、`.config`、备份、缓存、密钥、证书、数据库、日志等名称。
- 被跳过的路径写入 JSON `excluded_paths`，原因包括 `hidden_file`、`hidden_directory`、`sensitive_file`、`excluded_directory`。
- 候选白名单为常见服务配置扩展名/文件名（`.conf`、`.cfg`、`.ini`、`.yaml`、`.yml`、`.toml`、`.properties`、`.xml`、`.json`、`Caddyfile` 等）。

## 5.1 可选内容提取

`--allow-sensitive` 仅作用于已发现、可读的普通配置文件，提取 key/password/token 类字段、URL 内嵌凭据和私钥块起始行。限制：2,000 文件、单文件 256 KiB、单值 1,024 字节、500 findings。**默认关闭**；报告中 `sensitive_findings` 与 `sensitive_scan` 记录结果和限制状态。

## 5.2 Windows 规则

- 外部规则可声明 `platforms: [windows]`。
- 默认路径和模式支持 Windows 绝对路径。
- 进程名匹配自动忽略 `.exe` 后缀。
- 内置 30 条规则为 Linux 规则，在 Windows 运行时按平台过滤，不参与发现。
- Windows 包管理器采集标记为 `unsupported_platform`。

## 6. 内置规则清单（30）

| ID | 名称 | 类别 |
|---|---|---|
| `apache` | Apache HTTP Server | web_server |
| `nginx` | Nginx | web_server |
| `caddy` | Caddy | web_server |
| `lighttpd` | Lighttpd | web_server |
| `haproxy` | HAProxy | web_server |
| `tomcat` | Apache Tomcat | web_server |
| `php-fpm` | PHP-FPM | web_server |
| `traefik` | Traefik | web_server |
| `mysql` | MySQL | database |
| `mariadb` | MariaDB | database |
| `postgresql` | PostgreSQL | database |
| `redis` | Redis | database |
| `mongodb` | MongoDB | database |
| `memcached` | Memcached | database |
| `kafka` | Apache Kafka | middleware |
| `zookeeper` | Apache ZooKeeper | middleware |
| `rabbitmq` | RabbitMQ | middleware |
| `nacos` | Nacos | middleware |
| `elasticsearch` | Elasticsearch | middleware |
| `logstash` | Logstash | middleware |
| `kibana` | Kibana | middleware |
| `prometheus` | Prometheus | middleware |
| `grafana` | Grafana | middleware |
| `openssh` | OpenSSH Server | system |
| `samba` | Samba | system |
| `supervisor` | Supervisor | system |
| `rsyslog` | rsyslog | system |
| `chrony` | chrony | system |
| `docker` | Docker Engine | container |
| `containerd` | containerd | container |

## 7. 测试要求

`internal/discovery/engine_test.go::TestEveryBuiltinRulePositiveAndNegative` 为每条规则创建隔离 fixture，验证：

- 对应默认路径存在时发现且状态为 `candidate`、置信度 65。
- 空 fixture 中不产生该软件实例。
- 路径存在不会产生 `running` 或 `active`。
