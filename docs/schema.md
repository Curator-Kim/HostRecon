# HostRecon JSON 报告 schema 1.1

机器可读 schema：[`docs/schema.json`](schema.json)。示例：[`examples/report.json`](../examples/report.json)（合成数据，不代表真实主机）。

## 1. 顶层字段

| 字段 | 类型 | 说明 |
|---|---|---|
| `schema_version` | string | 固定 `"1.1"` |
| `tool_version` | string | HostRecon 版本 |
| `mode` | string | `quick` / `standard` / `deep` |
| `complete` | bool | 所选模式与范围是否完成；不代表发现主机全部配置 |
| `host` | object | 基础主机信息；`--config-only` 时仅保留 OS/发行版/架构 |
| `software` | array | 软件实例数组，按 `instance_id` 排序 |
| `environment` | array | 当前进程环境变量；使用 `--no-env` 时为 `[]` |
| `unassociated_configs` | array | 显式扫描目录中未关联到规则的配置候选 |
| `excluded_paths` | array | 被扫描策略跳过的显式扫描目录内路径及原因 |
| `sensitive_findings` | array | `--allow-sensitive` 提取的敏感配置值；默认 `[]` |
| `sensitive_scan` | object | 敏感提取是否启用、读取文件数、finding 数与截断状态 |
| `coverage` | object | 采集器状态、限制与警告 |

## 2. `host`

| 字段 | 类型 | 可空 | 说明 |
|---|---|---|---|
| `os` | string | 否 | 当前为 `linux` |
| `distribution` | string | 是 | 来自 os-release |
| `distribution_version` | string | 是 | 来自 os-release |
| `kernel` | string | 是 | `/proc/sys/kernel/osrelease` |
| `architecture` | string | 否 | Go 架构名 |
| `hostname` | string | 是 | `--no-hostname` 时省略 |

## 3. `software[]`

| 字段 | 类型 | 可空 | 说明 |
|---|---|---|---|
| `instance_id` | string | 否 | 当前为 `<rule_id>:default` |
| `rule_id` | string | 否 | 规则 ID |
| `name` | string | 否 | 软件名 |
| `category` | string | 否 | 五类枚举 |
| `version` | string | 是 | 包版本；未知为 `null` |
| `runtime_status` | string | 否 | `running` / `installed` / `stopped` / `unknown` |
| `executable` | string | 是 | 进程可执行路径；未知为 `null` |
| `service_names` | array | 否 | 实际匹配的运行单元名 |
| `package_names` | array | 否 | 实际匹配的已安装包名 |
| `config_files` | array | 否 | 配置候选，按路径排序 |
| `environment` | array | 否 | 规则匹配进程的环境变量；敏感值默认 `null` |
| `warnings` | array | 是 | 实例级警告 |

不同规则即使共享同一路径也保持独立实例，例如 MySQL 与 MariaDB 的 `/etc/my.cnf`。

## 4. `config_files[]`

| 字段 | 类型 | 可空 | 说明 |
|---|---|---|---|
| `path` | string | 否 | 展示路径 |
| `normalized_path` | string | 否 | 规范化绝对路径 |
| `exists` | bool | 是 | 无法判断时为 `null` |
| `readable` | bool | 是 | 当前身份可读性；无法可靠判断为 `null` |
| `permissions` | string | 是 | 四位八进制权限，例如 `"0644"` |
| `check_status` | string | 否 | `ok` / `not_found` / `permission_denied` / `wrong_type` / `symlink_skipped` / `out_of_scope` / `unchecked` |
| `status` | string | 否 | `active` / `referenced` / `installed` / `candidate` / `unknown` |
| `confidence` | int | 否 | 0–100 的启发式等级，不是概率 |
| `evidence` | array | 否 | 证据数组 |

`exists=false` 与 `permission_denied` 不等价；后者必须使用 `exists=null` 或未知语义表达，不能宣称文件不存在。

## 5. `evidence[]`

| 字段 | 类型 | 说明 |
|---|---|---|
| `type` | string | `default_rule` / `config_pattern` / `package_conffile` / `package_installed` / `service_unit` / `process` / `directory_scan` |
| `rule_id` | string | 可选，关联规则 |
| `source` | string | 可选，规则名、包名或授权目录 |
| `note` | string | 可选，简短说明 |

证据不包含配置正文、原始命令行、环境变量或秘密值。终端输出不展示 evidence；evidence 仅保留在 JSON 中。

## 6.1 `environment[]`

| 字段 | 类型 | 说明 |
|---|---|---|
| `name` | string | 变量名 |
| `value` | string/null | 变量值；敏感变量在未使用 `--reveal-env` 时为 `null` |
| `source` | string | `self` 或 `pid:<pid>:<comm>` |
| `sensitive` | boolean | 名称是否为敏感类 |
| `truncated` | boolean | 值是否被长度上限截断 |

## 6.2 `excluded_paths[]`

| 字段 | 类型 | 说明 |
|---|---|---|
| `path` | string | 被跳过的路径 |
| `reason` | string | `hidden_file` / `hidden_directory` / `sensitive_file` / `excluded_directory` |

## 6.3 `sensitive_findings[]`

| 字段 | 类型 | 说明 |
|---|---|---|
| `path` | string | 配置文件路径 |
| `line` | integer | 行号 |
| `kind` | string | `config_value` / `url_userinfo` / `private_key_block` |
| `key` | string | 可选，敏感键名 |
| `value` | string | 提取到的值（可能被截断） |
| `truncated` | boolean | 是否被单值长度上限截断 |

## 6.4 `sensitive_scan`

| 字段 | 类型 | 说明 |
|---|---|---|
| `enabled` | boolean | 是否使用 `--allow-sensitive` |
| `files_scanned` | integer | 检查的候选文件数 |
| `files_read` | integer | 实际读取的文件数 |
| `findings` | integer | finding 数量 |
| `truncated` | boolean | 是否存在值截断 |
| `limit_reached` | boolean | 是否达到文件/数量上限 |

## 6. `coverage`

| 字段 | 类型 | 说明 |
|---|---|---|
| `collectors[].name` | string | `host` / `services` / `packages` / `environment` / `rules` / `scanner` / `discovery` / `sensitive` |
| `collectors[].status` | string | `completed` / `skipped` / `degraded` / `failed` |
| `collectors[].reason` | string | 可选原因，如 `quick_mode`、`dpkg`、`budget_limit` |
| `limits_hit` | array | 预算/模式限制标识 |
| `warnings` | array | 经过筛选的警告，不含原始命令输出或文件内容 |

## 7. 退出码与输出

- stdout 仅写所选报告；诊断写 stderr。
- `--output` 使用 `O_EXCL` 和 `0600`，不覆盖已有文件。
- 退出码：`0` 完成，`1` 致命，`2` 参数/规则非法，`3` 部分完成。
- 部分完成时仍保证 JSON 可解析，并在 `complete=false` 与 `coverage` 中标识原因。
