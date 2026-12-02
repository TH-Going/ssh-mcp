# 服务器控制台 (`ssh-mcp`) · 跨平台 Rust 桌面版

基于 **Rust + Tauri v2** 构建的受控 Linux 服务器运维控制台与本地 MCP 服务端（支持 **Windows 10/11 x64** 与 **macOS Apple Silicon / Intel**，默认版本 `1.0.0`）。

## 核心特性

- **双端安装包与平滑自动更新**：
  - **Windows**：提供默认简体中文界面的 NSIS 当前用户安装包（`currentUser` 免 UAC 弹窗，自动随包部署 `ssh-mcp.exe` 与 `ssh-mcp-stdio.exe`，覆盖升级或卸载默认保留 `%LOCALAPPDATA%\sshMcp` 加密数据）；
  - **macOS**：提供 Apple Silicon (`aarch64`) 与 Intel (`x86_64`) 独立 `.dmg` 安装包（数据存储在 `~/Library/Application Support/sshMcp`，权限自动限制为 `0700`）；
  - 「设置 -> 版本更新」内置基于 **GitHub Releases** 的公钥验签自动版本更新（后台静默下载，就绪后一键平滑重启升级）。
- **单屏可拖拽双栏控制台**：极简服务器卡片网格、实时 `CPU / 内存 / 磁盘` 占用进度条、卡片级一键切换 `需审批 / 全自动` 控制模式、待审批队列与分页任务管理。
- **智能只读免审批与高危硬拦截**：
  - 在 `需审批` 模式下，所有**专用只读 MCP 工具**及通过词法与参数白名单校验的**只读 `shell_execute` 查询命令**（支持常用排查命令、安全管道 `|` / `&&` 及 `sudo` 只读查询）自动免审批直接执行；
  - `file_upload`、`file_download`、`service_control`、Docker 清理删除及任何含写入/删除/重定向/命令替换语义的操作强制人工审批；
  - 即使处于 `全自动` 模式，包含 Volume 数据卷删除的 Docker 清理计划依然强制独立人工审批。
- **内置 Skills 自动热更新闭环**：控制台启动、版本升级及 AI 客户端连接时，自动校验指纹并将内置 7 个 `ssh-mcp-*` Skills 热更新至本机各 AI 客户端目录（含防降级保护与跨版本调用 `_skillsAutoUpdated` 会话重载通知）。
- **纯 Rust 异步 SSH / SFTP / PTY 引擎**：基于 `russh` + `russh-sftp`，零外部 OpenSSL 动态库依赖；支持**托管私钥**、**密码**、**本机密钥路径（支持 `~/` 展开）**及系统 **OpenSSH Agent**（Windows 命名管道 `\\.\pipe\openssh-ssh-agent` / macOS `SSH_AUTH_SOCK`）；内置 `xterm.js` 全功能交互式终端。
- **严格主机密钥防劫持（Manual TOFU）与系统原生凭据保护**：首次连接强制展示 `SHA256` 指纹确认，密钥变更触发红色拦截告警；Windows 采用 **DPAPI**、macOS 采用 **系统钥匙串（Keychain）** 配合 AES-256-GCM 加密存储凭据，支持 Argon2id 口令加密备份导出与跨平台（Windows ↔ macOS）冲突预览恢复。
- **后台常驻与原生交互式审批通知**：单实例运行，点击关闭默认隐藏至系统托盘（Windows）或顶部菜单栏（macOS，点 Dock 图标可重新唤起）；新增待审批请求、失败告警或新版本下载就绪时推送系统原生通知，支持在通知弹窗中直接点击「批准 / 拒绝」（若 macOS 处于非 `.app` 环境则自动回退为普通通知）。

## macOS 首次启动说明（自签名版本）

由于当前 macOS 安装包采用自签名（ad-hoc）构建，未经过 Apple 官方公证，首次拖入「应用程序」后若系统提示“无法验证开发者”或“已损坏”，请在终端执行一次以下命令解除隔离属性即可正常运行：

```bash
xattr -cr /Applications/服务器控制台.app
```

> 提示：自签名版本在后续升级后，首次解密本机服务器凭据时 macOS 可能会再次提示授权访问钥匙串，点击「始终允许」即可无损保留所有已配置服务器。

## 目录结构

- `crates/ssh-mcp-core`：纯 Rust 核心业务库（DPAPI/Keychain、ACL/权限、注册表/LaunchAgent 自启、SQLite WAL、智能只读与高危风险策略、SSH/SFTP/PTY、Docker 两阶段安全清理、Skills 热更新套件与 21 个 MCP 工具）
- `crates/ssh-mcp-stdio`：轻量 MCP `stdio` 桥接程序（`ssh-mcp-stdio` / `ssh-mcp-stdio.exe`，作为 Sidecar 随安装包一同分发）
- `src-tauri`：Tauri v2 跨平台桌面宿主、原生交互式通知桥接与自动更新服务
- `src`：React + TypeScript + Ant Design 5 + `@xterm/xterm` 单屏界面
- `skills/`：AI 客户端专用 Skills 套件（编译期内嵌并自动热同步至本机 AI 目录）

## 开发、测试与安装包构建

```bash
# 1. 前端类型检查与静态资源打包
pnpm typecheck
pnpm build

# 2. 运行 Rust 核心、只读策略与安全测试套件
cargo test --workspace

# 3. 一键构建本机安装包与自动更新签名产物
# Windows -> NSIS 中文安装包 (.exe + .sig)
# macOS   -> DMG 安装包 + Updater (.dmg + .app.tar.gz + .sig)
pnpm build:installer
```

## GitHub Releases 双端自动发版配置

仓库已内置 [.github/workflows/release.yml](.github/workflows/release.yml)（并行构建 Windows x64 + macOS Apple Silicon + macOS Intel 并合并生成跨平台 `latest.json`）：
1. 在 GitHub 仓库 `Settings -> Secrets and variables -> Actions` 中新建 Secret：
   - `TAURI_SIGNING_PRIVATE_KEY`：填入本地 `.tauri-keys/ssh-mcp.key` 文件全文内容；
   - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`：若无私钥密码可留空或不创建。
2. 修改版本号后推送标签（例如 `git tag -a 1.0.1 -m "Release 1.0.1" && git push origin 1.0.1`），GitHub Actions 将自动编译三端安装包、合并签名后的 `latest.json` 并发布至 GitHub Releases，Windows 与 macOS 客户端均可在「设置 -> 版本更新」中自动检测并一键升级。
