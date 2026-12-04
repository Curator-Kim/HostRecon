# HostRecon v0.1.0

首个 MVP 版本：面向获得明确授权的 Linux 主机，提供**离线、只读、可解释**的主机资产与配置文件发现能力。

## 主要能力

- 结构化关联：软件实例 — 服务 — 软件包 — 配置文件 — 发现证据。
- 30 条内嵌 YAML 规则，支持外部规则与严格安全校验。
- Linux 主机信息、systemd 运行单元、`/proc` 进程身份、dpkg/RPM 元数据。
- quick / standard / deep 三种模式，支持超时、条目预算、并发和显式扫描目录。
- table / JSON 输出，JSON schema 1.0。
- 权限受限、模块缺失、预算耗尽、超时均输出可解析的部分报告和明确原因。
- 符号链接、挂载边界、FIFO/设备、敏感目录与文件类型防护。

## 安全边界

- 仅用于已获授权的主机。
- 默认离线、只读、单主机运行。
- 不采集配置正文、完整命令行、环境变量、凭据、私钥、数据库或日志内容。
- 不自动提权，不修改系统服务或配置。

## 构建与验证

- 开发验证 Go：`go1.26.7 linux/amd64`
- `go test ./...`、`go test -race ./...`、真实二进制集成测试通过。
- 语句覆盖率：75.7%。
- amd64 已在本机执行验证；arm64 已完成交叉构建，未在 arm64 实机/qemu 验证。
- 热缓存性能：standard 20k 约 0.231s / 21 MiB RSS；deep 100k 约 0.892s / 69 MiB RSS。
- 冷缓存、真实发行版矩阵、容器隔离场景未验证。

详细记录见仓库中的 `TASKS.md`、`docs/performance.md`。

## 资产

- `hostrecon-linux-amd64`
- `hostrecon-linux-arm64`
- `SHA256SUMS`
- `build-info.txt`

> arm64 产物仅证明交叉构建成功，不代表目标架构实机兼容。

## 快速开始

```bash
chmod +x hostrecon-linux-amd64
./hostrecon-linux-amd64 --version
./hostrecon-linux-amd64 --mode quick --format json
./hostrecon-linux-amd64 --validate-rules
```
