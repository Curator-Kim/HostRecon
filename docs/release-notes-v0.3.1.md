# HostRecon v0.3.1

Windows 启动修复。

## 修复

- 修复 Windows 上启动时报错：

  `built-in rule builtin/apache.yaml: config_patterns "/etc/apache2/conf-enabled/*.conf": pattern is not absolute`

- 原因：`CleanPattern` 使用 `filepath.IsAbs`，在 Windows 上将 `/etc/...` 视为相对路径。
- 修复：改为跨平台校验，同时接受 Unix `/...`、Windows `C:\...` / `C:/...` 与 UNC 路径。
- 规则文档中的 Linux 内置规则在 Windows 上仍会按 `platforms: [linux]` 过滤，不参与发现。

## 验证

- `go test ./internal/fsutil ./internal/rules` 通过。
- `./scripts/test.sh`、race 测试、集成测试通过。
- Windows amd64/arm64 交叉构建通过；未在 Windows 实机执行。
