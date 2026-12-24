[English](/README.md) | [简体中文](/README.zh_CN.md)

# Adam VPS 一键管理脚本（v9.6）

[![CI — Build, Lint & Test](https://github.com/siyep/nowhere-/actions/workflows/ci.yml/badge.svg)](https://github.com/siyep/nowhere-/actions/workflows/ci.yml)
[![Release v9.6](https://img.shields.io/badge/release-v9.6-blue)](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.6)

Adam 是面向 Linux VPS 的静态 Go 管理工具，提供交互菜单、命令行子命令和声明式 `adam apply`。它可安装、加固并维护 **Nowhere v3.6.1（NW3）**、**Snell v6**、**Xray（SS2022 / VLESS REALITY / XHTTP / dokodemo-door）**、**Realm 端口转发**、**域名反代（Caddy / Cloudflare Tunnel）**，并集成统一证书/端口/服务注册中心、UFW / `firewalld` 防火墙、Fail2ban、系统网络调优、加密备份恢复、告警推送、多客户端导出与两段式自愈维护。

内置中英双语界面与命令行（`adam lang zh` / `adam lang en`、`adam --lang en ...` 或 `ADAM_LANG=en adam`），自动化部署支持 `--yes` / `-y`、`--non-interactive`、`ADAM_ASSUME_YES=1` 与 `adam apply`。

### 卸载 Adam

在终端运行 `sudo adam uninstall-script`，或从主菜单选择 **11) 脚本卸载**。选择是否清理防火墙规则、Cloudflare 凭证和 `/etc/nowhere`，然后确认执行。Adam 会先停止并卸载受管服务，再删除自己的命令和定时任务。Nowhere 菜单第 16 项卸载 Nowhere 服务，并保留 Adam。

---

## 快速开始与升级

### 安装 v9.6

请以 `root` 身份在 Bash 中运行以下命令。安装脚本会自动识别系统架构，并用预置的 SHA-256 校验值验证下载的引导程序。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh)
```

引导程序验证核心程序的官方 SHA-256、ELF 架构和内嵌的发行标签，并在 `/usr/local/bin` 安装 `adam-core` 与 `adam`、`zt`、`pz`、`cxpz`、`cq` 入口。运行 `sudo adam menu` 可再次打开菜单。

<details>
<summary>按架构手动下载</summary>

请在新目录中运行以下示例。对于 64 位 ARM、32 位 x86 或 ARMv7，将所有 `amd64` 分别替换为 `arm64`、`386` 或 `arm`。 [v9.6 发行版](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.6)

```sh
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.6/adam-bootstrap-linux-amd64 && \
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.6/adam-bootstrap-linux-amd64.sha256 && \
sha256sum -c adam-bootstrap-linux-amd64.sha256 && chmod +x adam-bootstrap-linux-amd64 && \
sudo ./adam-bootstrap-linux-amd64 --tag nowhereV9.6
```

</details>

### 本地构建与安装 Go 管理器

```sh
go -C core run ./cmd/repotool build /tmp/adam-build
sudo /tmp/adam-build/adam-bootstrap-linux-amd64 --from-local /tmp/adam-build/adam-core-linux-amd64
sudo adam menu
```

### 从 v8.9 / v9.0 升级

在已安装 v9.0 的主机上直接运行 `sudo adam update-script` 即可原地升级 `adam-core`（自动保留旧版二进制用于回滚）。在已安装 v8.9 的主机上运行 `sudo adam update-script`，然后运行 `sudo adam menu`——过渡脚本会在首次使用时安装经过校验的 v9.6 Go 二进制，再将命令交给 Go 管理器。升级会沿用现有服务标识与配置路径。 [ADR-001](docs/adr-single-binary-core.md)

原有的 v8.9 安装器及校验文件可从旧版发行页下载。 [v8.9 发行版](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.9)

自动部署可使用 `--non-interactive` 或 `adam apply <profile.env|--env> [--dry-run]`。

---

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 系统与初始化 | Debian 11+ / Ubuntu 20.04+（`apt`）、RHEL / Rocky / Alma / Fedora（`dnf`/`yum`，自动引导 EPEL）、Alpine（`apk`）；支持 `systemd`、OpenRC 与无 systemd 容器（cron 兜底） |
| 架构 | `adam-core` 支持 `x86_64`、`arm64`、`i386` 与 `armv7l`。各组件的架构支持以其上游发布为准。 |
| 权限 | `root`（`--version`、`--help`、`caps` 无需 `root`） |
| 网络 | 能访问 GitHub、`dl.nssurge.com`（安装与自动更新需要） |
| 可选 | Cloudflare API Token（DNS-01 证书 / Tunnel）；只读 `GITHUB_TOKEN`（将 GitHub API 限额从 60 次/时提升至 5000 次/时） |

XanMod 内核仅支持 `x86_64` 且不能在 LXC / OpenVZ 等容器类虚拟化中使用。

---

## v9.6 更新内容

- **Snell DNS stub 兜底**：新装时首个有效 nameserver 为回环 stub（如 `127.0.0.53`）则 Snell 上游默认 `8.8.8.8, 1.1.1.1`；新增端口继承主端口 DNS，手动 DNS 在安装/更新/修复时保留，非法上游（回环/未指定/组播）拒绝。

## v9.5 更新内容

**单向告警。** 在自动维护菜单选 23，从本机权限为 `0600` 的文件导入到 `/etc/adam/notify.json`。以下地址仅作示例。
```json
{"node_id":"edge","cooldown_hours":12,"channels":[{"kind":"webhook","url":"https://example.org/alerts"}]}
```
节点填别名。Telegram 填 `token` 和 `chat`，Bark 填 HTTPS 推送地址，ntfy 和 webhook 填 HTTPS 地址，可选 Bearer 令牌。凭证只存本机，不开放监听端口。自愈反复重启、证书续签失败或剩余不足 14 天、备份失败和巡检异常共用推送通道。冷却 6–24 小时，默认 12 小时。恢复通知附带抑制次数，测试不受冷却限制。状态文件 `/var/lib/adam/notify-state.json` 权限为 0600。

```text
adam notify status --json
adam notify test --json
adam integrity init --json
adam integrity verify --notify --json
adam doctor --smoke --json
adam fleet audit --baseline /etc/adam/fleet-baseline.json --nodes edge,exit --notify --json
adam fleet upgrade --core realm --version v2.9.7 --canary --canary-node edge --dry-run --json
adam export render --all --out ./profiles-new --json
adam fleet relink --node exit --new-ip 203.0.113.10 --json
```

**完整性与灰度。** 仅在可信机器上初始化。自动维护菜单 24 将 SHA-256 摘要及服务、cron、容器白名单保存到 `/var/lib/adam/integrity.json`，重新初始化会接受当前状态。校验只读。每台 Snell 目标机的 `/etc/adam/snell.sha256` 应填写可信的解压后可执行文件摘要，权限 0600。每日维护在已有基线和节点清单时执行巡检。可选的节点期望基线（0600）示例为 `{"versions":{"realm":"v2.9.7"},"zram":true,"realm_udp_timeout":60}`。先预演，再将 `--dry-run` 换成 `--yes` 执行，加 `--canary-only` 可只做试点。逐台验证完整性、版本和监听端口，失败即停。退出码 1 表示运行或 SSH 错误，2 为参数或权限错误，10 为漂移，11 为完整性异常，12 为回滚验证成功，13 为回滚失败。遇到 13 请检查 `alert_failed` 并立即人工介入。

**离线导出与迁移。** 输出目录须为新目录。单端可用 `--client surge|egern|mihomo|singbox` 替代 `--all`。可信本机模板 `--template` 必须保留 `{{.Body}}`，可使用 `{{.Client}}` 和 `{{.Count}}`。本机可用 `--override-addr host:port`，多机离线用 `--fragments DIR --inventory FILE`，将各机 `adam export --format FORMAT --raw` 结果保存为 `DIR/<别名>/{surge,mihomo,singbox}.raw`，权限 0600。Egern 复用 Surge 数据。JSON 仅返回路径、数量与摘要，成品含凭证，请妥善保管。

清单的 `Via` 描述客户端链路。实际 Realm 中转边另存于 `<清单路径>.relays.json`（0600），例如 `[{"from":"edge","to":"exit","rule":"001","target_host":"exit.example.org","target_port":443,"protocol":"xray","send_proxy":false}]`。填写真实规则 ID 和当前目标，Snell 禁开 PROXY。预览确认后再加 `--apply --yes --re-export`。恢复时指定 `--node` 和 `--new-ip` 后确认联动，自动化可显式加 `--relink`。先核实 SSH 主机密钥。

### 核心版本与主节点管理

**12）核心版本管理** 支持 Xray、Realm、Snell 和 Nowhere。示例为 `adam core set xray --tag v26.11.9`、`adam core list xray`、`adam core rollback xray --index 1`（或 2）、`adam core unlock xray`。Nowhere 须先配置角色。Snell 须用 `--sha256` 提供解压后可执行文件的可信摘要。锁定后跳过自动升级。Xray 使用候选核心测试现有配置，其他核心在独立 Linux 网络命名空间内短暂试运行，无法隔离时中止替换。请保护 `/var/lib/adam/core-history`，其中保存二进制、配置、凭证和 Xray 地理数据。

**证书。** 使用 Cloudflare DNS-01 时，Portal 安装或 Xray TLS 节点创建可加 `--wildcard example.org` 同时签发根域和 *.example.org。节点域名仍填实际主机名。复用时跨 Certbot 证书目录核对 SAN、私钥和至少 15 天有效期。`adam status --json` 和 `adam doctor --json` 的 `certificates[].days_left` 返回剩余天数，不含证书路径或密钥。

**13）主节点管理及备份** 默认走 SSH 60000 密钥登录。先在目标安装 Adam 并核对 known_hosts。无需 SSH agent、转发或新增常驻进程。清单默认为 `~/.config/adam/fleet.json`（0600），可用 `--inventory` 指定。主机需安装 SSH 客户端并能写入输出目录。

```text
adam fleet add --node edge --host edge.example.org --identity /root/.ssh/id_ed25519
adam fleet add --node exit --host exit.example.org --identity /root/.ssh/id_ed25519 --via edge
adam fleet list
adam fleet status
adam fleet doctor
adam fleet upgrade --canary-only --yes
adam fleet upgrade --canary --yes
adam fleet export --out ./new-profiles
adam fleet backup --config /root/r2.json
adam fleet objects --node edge --config /root/r2.json
adam fleet download --object OBJECT --out ./new.tgz --config /root/r2.json
adam fleet restore --node exit --object OBJECT --new-ip 203.0.113.42 --config /root/r2.json --yes
adam fleet schedule --hour 3 --config /root/r2.json --yes
```

`edit` 使用与 add 相同的字段，删除用 `remove --node NAME`。`--canary-only` 只升级首台供观察。用 `--canary` 逐台执行，每台升级前记录运行状态，升级后检查 doctor，出错即停。离线导出生成四份含凭证的私密配置。Surge、Mihomo 和 sing-box 自动绑定中转首个兼容入口，缺少中转时跳过相关落地节点。Egern 2.22.0 及以上支持 Shadowsocks 和 Snell v1–v6。Snell v6 导出的 `mode` 须与服务端一致（`default`、`unshaped` 或 `unsafe-raw`）。多跳中转链通过 `prev_hop` 逐级绑定上一跳在 Egern 中的首个兼容条目。中转没有兼容条目时，Adam 跳过依赖它的节点并提示。

R2 私密 JSON 文件设为 0600，字段为 Account、Bucket、Prefix、Access、Secret、Passphrase（至少 16 字节）、Keep（每节点默认 7 份）。可通过 R2_ACCOUNT_ID、R2_BUCKET、R2_PREFIX、R2_ACCESS_KEY_ID、R2_SECRET_ACCESS_KEY、ADAM_BACKUP_PASSPHRASE、R2_KEEP 覆盖。root 定时任务依赖 /etc/cron.d，需绝对路径和完整配置文件，小时填 -1 取消。请另存口令。主节点上传前按 v1 格式用 AES-256-GCM 分块加密并绑定源节点及对象名，不兼容未带版本的开发期备份，下载时解密到新建的 0600 文件。恢复会覆盖目标配置。本地 `adam restore FILE --new-ip IP` 改写公网 IP、网卡绑定并按目标架构补装缺少的核心。确认目标后再用 `--non-interactive --yes`。

Fleet 归档加密前上限为 512 MiB。R2 前缀会合并重复斜杠并去掉首尾斜杠。迁移时请提供公网地址。Adam 保护当前 SSH 会话和实际监听端口，并按目标网卡所属区域同步 firewalld 规则。迁移前先确认新机可以通过 SSH 登录。

备份只含配置和凭证。目标机已有的本机核心会保留，缺失核心按目标架构安装，尽量使用记录的版本（Xray 走安装器通道）。先检查旧配置兼容性，旧版本不可用时请先安装兼容的本机核心。Snell 上游未发布可信 SHA-256。自动补装沿用 HTTPS、压缩包、架构及版本检查，记录本地审计摘要。如需严格校验，请先用 `adam core set snell --tag VERSION --sha256 HASH` 安装，摘要必须来自可信的**目标架构解压后可执行文件**，不能沿用另一架构的摘要。

**Xray 核心选项。** 全局设置示例为 `adam xray options --json '{"loglevel":"warning","domainStrategy":"AsIs","udp":true,"fragment":false,"noise":false,"mux":0,"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIP","disableCache":false},"sockopt":{"tcpKeepAliveIdle":60,"tcpFastOpen":false}}'`。mux 仅用于非 Vision 的 VLESS 出站，配置出口分流后由分流模块管理 DNS。嗅探设置对所有节点生效。将 `"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}` 加到同一个 JSON 对象。UDP 开关仅控制默认直连，不覆盖住宅出口与 CN 屏蔽。省略的选项保留原值，false 或 0 显式关闭，null 删除单项，使用 `--reset` 清除全局设置，分享链接不变。

## v9.3 更新内容

- **Snell v6 加固**：最新版发现改为以官方发布说明结果为起点二次探测，覆盖 `rc1` 与跨 patch 预发布、接受连字符 tag，并区分网络失败与 404，确保能拉到官方最新测试版/正式版。ARMv7 改为明确报错（官方 v6 已砍 `linux-armv7l`）。健康检查改用 `version.txt` 比版本并放宽超时。
- **Snell 更新安全**：新增 `SNELL_AUTO_UPDATE_POLICY`（`all` / `stable-only` / `notify-only`），向导里 beta 通道自动更新默认关，新大版本与预发布升级改为告警而非静默应用。`unsafe-raw` 默认只监听回环地址，公网监听需显式开启。
- **Snell 配置**：新增自定义 DNS 上游（`dns`）与 `egress-interface`（含 systemd/OpenRC 能力注入）、`--listen-host`，写配置时清除 legacy `obfs`/`ipv6` 字段，Surge 导出仅 v6+ 写 `mode=`，reuse/TFO 开关，多端口可原地改配，按端口看日志与 `SNELL_LOG_LEVEL`，深度健康检查，下载 SHA-256 改为 append-only 审计日志。
  - 新装时若 `/etc/resolv.conf` 中首个有效 nameserver 为回环地址（如 `127.0.0.53`），Snell 默认使用 `8.8.8.8, 1.1.1.1`，否则沿用系统解析。可用 `--dns-servers 9.9.9.9,1.1.1.1` 指定上游，填 `-` 或 `none` 使用系统解析。新增端口默认继承主端口 DNS。保留已有设置，不修改系统 DNS 文件。
- **Nowhere 跟随上游**：上游仍为 `v3.6.1`；分享链接始终显式写 `net=tcp`（UDP 原本已有 `net=udp`），对齐上游分享 URL 说明。

## v9.1 更新内容

- **全面跟进 Nowhere `v3.6.1`（`TARGET_NW_VERSION="v3.6.1"`）**：
  - 对齐上游 `v3.6.0+` 默认 Morph 配置：Portal/Egress 向导、Egress URL 解析与 `adam apply` 默认档位均更新为 `grade=core` + `cipher=aes`。
  - 服务端 URL（`portal://`、`vector://`、`egress://`、`nowhere fingerprint`）以及 `nowhere://` 分享链接、`anywhere://` 深链与二维码始终显式写出 `morph=1&grade=<grade>&cipher=<cipher>`（或 `morph=0`），彻底避免跨越 `v3.5.x` / `v3.6.x` 及新旧客户端时默认参数漂移。
  - 新增 `v3.6.0` 跨大版本安全护栏（UDP Socket Extension 线协议不兼容 + Morph 默认值切换）：自动更新禁止静默跨过 `v3.6.0`，交互式 `update` / `select-version` 会弹出对端确认，非交互升级需显式传入 `--peers-upgraded`，并补全中英双语 `v3.6.0` 与 `v3.6.1`（直连 UDP 每流 LRU 缓存）升级提示。
- **Nowhere 稳定性与体验修复**：
  - 修复 `config.txt` 与 `adam config` 中 Morph Prelude 始终显示为空（`MORPH_TCP_PRELUDE_VALUE` / `MORPH_UDP_PRELUDE_VALUE`）的问题；常用运维命令提示按 `systemd` / OpenRC / 容器环境自适应，区分无 init 环境下的 `adam logs` 报错提示。
  - 修复 `backup` / `restore` 校验白名单，支持备份与恢复 `acme.sh`（`letsencrypt-dns`）在 `/etc/nowhere/certs/<domain>/*.pem` 下的证书文件；向导与 ACME 流程增加 `acme.sh` 安装前置检查与安装引导。
  - 修复 Egress 模式下 `adam nowhere-repair` 丢弃 `EGRESS_HANDSHAKE_TIMEOUT` 的问题；`tls=1` 临时缺失指纹时不再丢弃全部链接，改为降级展示可用分享链接并给出告警。
  - 修复 Egress URL 解析与粘贴清洗为上游“首个有效重复参数生效”语义；修复 OpenRC 下 `adam doctor` 误报 `/etc/nowhere/.service.env`（`0640`）权限告警；为低权端口绑定/权限受限启动失败补充定向 root 回退；确保每日维护即使未配置通知器也会刷新 `tls=1` 指纹；补齐 `adam apply` 证书复用检查、Prelude/握手超时/监听地址字段以及沙盒预演布局一致性。

## v9.0 更新内容

- 双语菜单、协议安装、服务维护与 `adam apply` 现由原生 Go 管理器运行。
- 提供 Linux amd64、arm64、386 和 ARMv7 的静态 `adam-core` 与安装器。每个下载文件均提供对应的 SHA-256 校验值，发行版还提供 `SHA256SUMS` 汇总文件。
- v8.9 主机可通过过渡脚本原地升级。后续可通过 `adam update-script` 更新 Go 管理器，更新时会保留上一版二进制以便回滚。

## v8.9 更新内容

以下内容对应已发布的 v8.9。

- Nowhere Portal 向导持有维护锁时仍显示提示，带认证的 Vector SOCKS 输入不会回显。TLS=1 和 TLS=2 的连接报告包含实际的 Anywhere 分享与导入链接，并在信任参数齐全时输出已启用的 Vector 和 Egress 链接。
- systemd 上的 Bash 和 adam-core 共用 Portal 声明式部署流程。应用时校验公网地址与 TLS 证书，默认保留现有共享密钥，服务启动失败时返回错误。请先安装 Nowhere 二进制。本机 Egress 服务通过 `adam install-egress` 安装。
- 二进制安装与升级要求上游 SHA-256 校验值。Nowhere 通过同一次切换发布证书与私钥，服务激活失败时恢复原配置。

## v8.8 更新内容

[Release v8.8（`nowhereV8.8`）](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.8) 已合并至 `main`（`SCRIPT_VERSION="8.8"`、`CoreVersion="8.8-core"`、`TARGET_NW_VERSION="v3.5.0"`），包含 **三步核心升级** 与 **Nowhere v3.5.0 模块更新**：

- **第一步：安全、TLS 与保活全面加固（`C1–C2`、`H1–H17`）**：
  - **恢复期提权与符号链接漏洞修复（`C1`、`C2`）**：解包前通过 Python `tarfile` + 严格 Bash 兜底（`_restore_validate_archive`）与 `nowhere_env_safe` 拦截 `.env` 命令注入、危险 Fail2ban 指令（`action*`/`filter`/`logpath`）、`renewal-hooks/*`、`cert-sync.sh`、`renewal/*.conf` 钩子及 SUID/SGID/sticky 权限；`tar` 解包强制 `--no-same-owner --no-same-permissions`；符号链接仅允许规范化的 Let's Encrypt `live/*.pem -> ../../archive/*/*.pem`（根除 `//`、`/./`、`..` 与 ` -> ` 绕过）。
  - **TLS 与 ACME 证书可靠性（`H1–H7`）**：双栈 IPv4/IPv6 DNS 校验（移除仅 IPv4 的 `--http-01-address 0.0.0.0`）、原子证书校验同步（取消 `0600` 降级兜底）、`$RENEWED_LINEAGE` 作用域 deploy hook、正确处理 `acme.sh` 退出码 `2`（未到期）与 `--ecc`/`--home`、同时巡检源证书与运行副本 `$CRT_RUNTIME` 过期/漂移、显式 `--cert-name`、可原子回滚的 `migrate-tls2`、80 端口续期哨兵（`/run/nowhere-certbot-renewing`）、`tls=1` 重启后指纹刷新与 `adam probe --local` SNI 保留。
  - **保活、并发锁、自更新与各模块加固（`H8–H17`）**：Watchdog 一段重启限频（30 分钟上限 3 次）与 fail-closed 健康检查、BusyBox `flock` + 原子 `mkdir`+PID 回退锁、默认严格 SHA-256 自更新（`MAINT_SCRIPT_STRICT_SHA=1`）防降级与自动回滚、非 `source` 安全加载 `state_load` 且保留环境 `GITHUB_TOKEN`、非 systemd `/etc/cron.d/adam-maintain` 兜底、全局 `--lang zh|en` / `--yes` / `--non-interactive` / 非 root `--version`、`dangerous` 确认保护与重试上限（最多 3 次）、Xray `IPIfNonMatch` 防 SSRF、防火墙防 SSH 锁死、幽灵 Portal 识别修复，以及 Snell / Xray / Realm / Xray-Fwd / Caddy / CF Tunnel / 系统调优模块修复。
- **第二步：统一证书注册中心、服务生命周期、端口注册表与 `adam apply`**：
  - **统一证书注册中心（`adam certs [list|check|sync]`）**：单一 TCP-80 ACME 租约协调器（`cert_reg_acquire_port80` / `cert_reg_release_port80`）、原子校验同步（`cert_reg_sync_copy`）、`$RENEWED_LINEAGE` 作用域续期钩子与跨服务证书过期/漂移检查。
  - **统一服务生命周期与多发行版完整支持（`adam caps`）**：统一识别 `debian` / `rhel` / `alpine` 与 `systemd` / `openrc` / `none` 初始化后端，RHEL/Rocky 自动引导 `epel-release`，提供最小权限 systemd 沙箱模板与 OpenRC 脚本生成，以及带健康检查自动回滚的原子二进制升级。
  - **统一端口注册表（`adam ports [list|check|sync]`）**：汇总 SSH、Nowhere、Snell、Xray、Realm、Caddy 全部 TCP/UDP 端口作为单一真相源，支持冲突检测、UFW / `firewalld` 同步（含 SSH 防锁死保护）及 `net.ipv4.ip_local_reserved_ports` 持久化。
  - **声明式无头部署（`adam apply`）**：非 `source` 安全解析配置档或 `--env`，支持 `--dry-run`、`--lang`、`--yes`、`--non-interactive`，一键复现 Nowhere（`tls=1`/`tls=2`）、Snell、自动维护与防火墙同步。
- **第三步（v8.8）：Go 单二进制核心**：
  - 零外部依赖的 Go 1.24 标准库（`CGO_ENABLED=0`）静态裁剪 ELF 二进制（`adam-core-linux-amd64` / `adam-core-linux-arm64`，`8.8-core`），原生实现 C1/C2 归档校验与 `restore`、OpenSSL 兼容的 AES-256-CBC PBKDF2-HMAC-SHA256（60 万次迭代）归档加密（`backup --encrypt --in/--out`）、`crypto/x509` Nowhere 证书检查/同步、`caps`、`ports [list|check|sync]`、完整 `backup`、声明式 `apply`（支持 `KEY=VAL` 与 `KEY="VAL"` 配置档）及与 Bash 同构的 `doctor [--json]`；交互 `menu` / 裸 `adam`、快捷命令（`zt`/`pz`/`cxpz`/`cq`）、实机 `restore`、`migrate-tls2`、ACME 证书签发续期与全部协议向导透明委派给 `/usr/local/bin/adam-nowhere-manager.sh`（详见 [ADR-001](docs/adr-single-binary-core.md)）。
- **Nowhere `v3.5.0` 模块更新（`TARGET_NW_VERSION="v3.5.0"`）**：
  - 新增 Morph 档位 `grade`（默认 `full` / `core`）与掩码算法 `cipher`（默认 `chacha` / `aes`），贯通 Portal / Egress 安装向导、配置/草稿持久化、`nowhere_env_safe`、独立参数校验、Portal / Vector / Egress / Anywhere 分享链接 / Probe URL 生成、`nowhere fingerprint`（携带 `NOW_MORPH_TCP_PRELUDE`）及 `adam apply`（`APPLY_NOWHERE_MORPH_GRADE`、`APPLY_NOWHERE_MORPH_CIPHER`）。
  - 默认保持 `grade=full` + `cipher=chacha`（默认 URL 不附加冗余参数），现有 URL、密钥与证书保持不变，旧版 `v3.3.0` 配置可直接兼容加载。
  - 扩展 `print_upgrade_notes` 中英双语升级提醒：覆盖 `v3.4.0`（`cipher=aes` 两端一致无协商/回退、QUIC 流控窗口调整为单流 `4 MiB` / 连接接收 `16/16/32 MiB` / 发送 `8/16/32 MiB`、Linux GNU 无 AVX `SIGILL` 修复）与 `v3.5.0`（`grade=core` 两端均须 ≥ `v3.5.0` 且 `grade`/`cipher` 完全一致）。
- **继承 v8.7 体验与运维优化亮点**：
  - 首次进入交互主菜单或安装任意组件（Snell / Xray / Realm / Caddy / Cloudflare Tunnel / Nowhere）均自动安装 `/usr/local/bin/adam`，彻底消除非 Nowhere 场景下的 `adam: command not found`。
  - `adam probe [target] [--local]` 支持命令行传参与非交互默认目标，云厂商 NAT 无回流导致公网探测超时时自动回环 `127.0.0.1` 复测定位故障边界；`tls=1` 指纹读取改为优先按当前 PID 读 journalctl，零 `tls connection failed` 报错污染日志。
  - `adam doctor` 在 `ss -p` 隐藏进程名时按托管端口自动回退识别监听、精简 Xray/Nowhere 版本展示、修复受限内核下 `ufw` 空白输出，`--json` 区分 `unconfigured` 与 `not-installed`；`xray`/`snell` 健康检查对只读 `ip_local_reserved_ports` 自动降级为提示。
  - `xray_add_ss` 加密方式严格循环校验；ML-DSA-65 `pqv` 改为摘要展示且超长链接跳过不可扫二维码；主菜单中英文框线精准对齐并显示脚本版本号；Xray 转发统一 `[::]:PORT` 格式；Caddyfile 改用 Tab 缩进消除格式警告；手动 `adam watchdog` 输出健康反馈。
- **继承 v8.6 全部核心能力**：
  - CSPRNG 随机引擎、Xray REALITY 多 `shortIds` + ML-DSA-65 后量子签名 + RTT SNI 择优 + `adam xray edit` 热轮换、Snell v6 32–48 位变长 PSK、Nowhere `HANDSHAKE_TIMEOUT=auto`、全链路 `secure_curl` + SHA-256/512 + ELF 校验（兼容压缩 GitHub JSON 与 `mawk`）、8 项 systemd 沙箱加固、AES-256-CBC（PBKDF2 600k）加密备份恢复、两段式 Watchdog 自愈（30 分钟冷却）、`adam notify` 告警与 `adam export mihomo|singbox|surge` 多客户端导出。

---

## 主菜单

```
── 协议安装 ──
1) Nowhere     Portal / Egress：安装、配置、连接信息、证书、版本、一键修复
2) Snell v6    安装、多端口、跟随官方测试版自动更新、健康检查、一键修复
3) Xray        SS2022 / VLESS：REALITY Vision、XHTTP REALITY/TLS/CDN、VLESS Encryption、热编辑、端口转发
── 系统与转发 ──
4) 脚本更新    更新本脚本（SHA-256 校验）/ 重装快捷命令
5) 防火墙      ufw / firewalld：安装、放行与删除端口、同步托管端口、启停
6) Fail2ban    SSH 防爆破：封禁时长、被封 IP、启停
7) 系统调优    TCP 调优（tcpfit）/ 内存优化 / XanMod 内核 / DNS / IPv4·IPv6 优先级 / 禁用 IPv6 / SSH 密钥登录
8) 自动维护    两段式保活 / 自动更新 / 加密备份恢复 / 诊断 / 全局修复 / 告警推送 / 客户端导出
9) Realm       TCP/UDP/WS/WSS 端口转发、批量建规、TOML 校验、导入导出、一键修复
10) 域名反代   Caddy 多域名自动 HTTPS 反代与 Cloudflare Tunnel
11) 脚本卸载
```

---

## 命令行用法

```bash
adam                                       # 打开主菜单
adam --version                             # 查看 Adam 版本（无需 root）
adam [--lang zh|en] [--yes] help           # 查看全部子命令
```

| 分类 | 示例 |
| --- | --- |
| Nowhere | `adam nowhere` · `adam install` · `adam config` · `adam status` · `adam update` · `adam rollback` · `adam probe [--local]` · `adam migrate-tls2` · `adam nowhere-repair` |
| Snell | `adam snell` · `adam snell install` · `adam snell add-port` · `adam snell del-port 30002` · `adam snell health` · `adam snell repair` |
| Xray | `adam xray` · `adam xray add` · `adam xray edit [tag]` · `adam xray links` · `adam xray health` · `adam xray repair` · `adam xray fwd` |
| Realm 与反代 | `adam realm` · `adam proxy` · `adam caddy` · `adam tunnel` |
| 统一子系统 | `adam certs [list\|check\|sync\|renew\|issue]` · `adam ports [list\|check\|sync]`· `adam caps [--json]` · `adam apply <profile.env\|--env> [--dry-run]` |
| 防火墙与 Fail2ban | `adam fw allow 443/tcp,8000-8100` · `adam fw sync` · `adam f2b bantime 1h` · `adam f2b banned` |
| 系统调优 | `adam tune tcp` · `adam tune xanmod` · `adam tune dns set` · `adam tune prefer ipv4` · `adam tune ipv6 off` |
| 运维与维护 | `adam repair` · `adam doctor [--json]` · `adam notify` · `adam export mihomo\|singbox\|surge` · `adam backup [--encrypt]`· `adam restore <文件>` · `adam update-script` · `adam lang [zh\|en]` |

**Nowhere 快捷命令**：`zt`（状态）· `pz`（配置）· `cxpz`（重新配置）· `cq`（重启）

### Xray 节点安装与凭证迁移

迁移单个 VLESS 或 SS2022 客户端时，可选 Xray 菜单的导入项，也可给 `add`、`edit`、`import` 传 JSON 来源。已有节点不自动迁移。支持权限 0600 的文件、标准输入（`-`）、`env:变量名`、`node:标签`、Xray 入站配置及 Adam 备份。用 `--source-tag` 选择一个入站。不要把私钥或密码写入命令行。

```console
adam --non-interactive xray import --credentials /root/node.json --tag migrated
adam xray add --type vision --credentials - --tag west --port 9443
adam xray edit west --credentials node:old --port 8443
adam xray import --credentials backup:/root/adam-backup.tgz --source-tag old --tag restored
```

部分 JSON 可包含 `type`、`port`、`uuid`、`privateKey`（32 字节，无填充 base64url）、`shortIds`（偶数位十六进制字符串数组，每个最多 16 位）、`dest`（host:port）、`serverNames`（数组）或 SS2022 的 `method` 和 `password`（base64）。支持 `--uuid`、`--short-ids`、`--server-names`、`--dest`、`--port` 覆盖。公钥在本地推导，新建只生成缺失的密钥，编辑保留未指定凭证，沿用加锁、端口检查与防火墙同步。传输与证书参数另行指定。加密备份请先在安全环境中解密。

输入 REALITY 伪装 SNI 或目标时会检查 Cloudflare 别名、地址段、AS13335（通过 Team Cymru DNS）和 HTTPS 响应头。命中后可换域名或输入 0 取消。CLI 默认拒绝，需显式传入 `--allow-cloudflare` 才能覆盖。Cloudflare 目标可能被滥用为公共中转。DNS 变化、共享网络、查询受阻、响应头被隐藏都可能导致误判或漏判。

### 自动化与 Realm 中转

`adam status --json` 与 `adam doctor --json` 输出无凭证监控数据，结构版本为 `schema_version: 1`。诊断检查已配置 REALITY 目标的 TLS 1.3、HTTP/2、证书、重定向和握手耗时。仅手动运行 `adam doctor --nearby` 时额外检查目标域名的公网 DNS 解析地址（串行，最多 3 个，间隔 1 秒），不扫描网段。`adam realm doctor` 检查已启用的 TCP 后端并报告连接 RTT，不据此推断 UDP 可达性。

```console
adam --non-interactive realm add --listen 0.0.0.0:8443 --remote backend.example.org:443 --through 192.0.2.10 --send-proxy-version 2
adam export --format mihomo --raw --override-addr relay.example.org:8443
```

Realm 新安装及新选版本要求 **v2.9.6+**，包含 PROXY protocol 内存泄漏修复。已有版本锁定保留。新配置显式写入 `zero_copy = true` 和 `udp_timeout = 60` 秒，保留已保存的 UDP 超时值。Realm v2.9.6 在 Linux 普通 TCP 上自动使用 splice，WS/TLS/WSS 由核心单独处理，配置不会强制开启 splice。同端口、同协议的 IPv4 和 IPv6 监听并存时，IPv6 端点设置 `ipv6_only = true`。

`send_proxy` 仅用于已启用 PROXY protocol 接收的落地服务，例如已配置接收的 Xray/REALITY 入站。**Snell 必须关闭该选项**。创建、编辑或导入规则时，Adam 会拦截已确认的本机 Snell 目标。远端或无法识别的目标请自行核实。

`--through` 填本机源 IP。仅在后端支持时开启 PROXY v1/v2。导出覆盖主连接地址和端口，保留 SNI 与独立下载入口。**导出含凭证**，通过 SSH 收集的结果须妥善保管。原始格式分别为 Mihomo YAML 列表项、Surge 代理行、singbox JSON 数组，仅包含客户端支持的类型。

### 服务端出站路由

```console
adam xray outbound add --name home --domains example.org,geosite:youtube --file /root/upstream.json
adam xray outbound edit --name home --domains all --failure closed
adam xray outbound list
adam xray outbound doctor
adam xray outbound remove --name home
```

配置文件使用 0600 权限，或通过 `--file -` 读取。结构示例为 `{"protocol":"socks","address":"PUBLIC_IP","port":1080,"user":"USER","password":"PASSWORD"}`。使用独立上游的公网 IP，不能指向本机。支持 SOCKS5（`socks`）、HTTP（`http`）、自有 `vless` 节点（`uuid`、`sni`，REALITY 可加 `publicKey`、`shortId`），以及一个 `wireguard`/WARP 对端（`secretKey`、`publicKey`、`local` CIDR 数组，可选三字节 `reserved`）。明文上游仅用于可信网络。

私网和大陆拦截规则优先。按域名分流要求域名可见，未匹配流量默认直连，可用 `all` 兜底。已匹配流量默认故障断开。**`--failure direct` 在 Xray 健康探测判定故障时可能暴露本机 IP**。配置出站后会阻止客户端的 53/853 端口请求，域名交给上游解析，WireGuard 通过隧道使用 1.1.1.1。客户端本地 DNS 和 DoH 需另行管理。诊断通过各自独立的出站访问 api.ipify.org。删除规则后可能恢复直连。

### 内存优化

进入**系统调优 → 内存优化**，位于安装 XanMod 内核的正上方。512 MiB–1 GiB 主机建议先优化再装内核。先查看状态并预览方案，再确认执行。

```console
adam tune memory status --json
adam tune memory apply --preset recommended --dry-run
adam tune memory apply --yes
adam tune memory apply --preset custom --swap-mb 1024 --zram-pct 50 --zram-algo auto --swappiness 60 --yes
adam tune memory resize --swap-mb 512 --yes
adam tune memory remove --yes
```

推荐方案优先使用单个 zram（内存的 50%，限制在 256–2048 MiB，优先级 100，按 zstd → lz4 → lzo-rle → lzo 选择），再使用 `/swapfile.adam`（优先级 10）。可用物理内存总量不足 1800 MiB 时目标为 1 GiB，否则为 2 GiB。推荐方案扣除已有磁盘 swap，自定义可显式指定大小。磁盘交换文件最多使用可用空间的 25%，并至少预留磁盘总量的 15% 或 1 GiB，取较大值。按 64 MiB 向下对齐，不足 256 MiB 时仅用 zram。自定义文件为 256–2048 MiB，以 64 MiB 递增，至少保留 512 MiB 空间。原地缩容前需有 512 MiB 可用空间，需桥接时为 768 MiB。仅在已用交换量超过 zram 空闲容量时建立 256 MiB 临时交换文件。已用交换空间超过可用内存的 85% 时中止 swapoff。不修改分区和云商 `/swapfile`。只有显式指定 `--replace-existing` 才替换非托管的 `/swapfile.adam`，原文件保留供卸载时恢复。

可选 `--preset disk` 或 `--preset zram` 单独使用其中一种。用 `--swap-mb 0` 或 `--zram-pct 0` 关闭对应层。启用 zram 时 swappiness 默认 60，并暂时关闭 zswap，纯磁盘时默认 10。当 `/run/reboot-required.pkgs` 列出 linux-image 包，或 vmlinuz 软链指向同系列的更新内核时，暂缓启用 zram。同架构 XanMod 内核的修订号按数值比较。运行 XanMod 时，指向 generic 内核的软链不会阻止启用 zram。应用前自动检查运行内核的 zram 设备或可加载模块。设备被占用、模块不可用或加载失败时，推荐方案降级为纯磁盘并提示原因，显式要求 zram 时则报错。内存优化菜单和 `adam tune memory status` 均显示内核类型、zram 可用性和原因。加上 `--json` 可只读获取内核类型 `kernel_type`（xanmod、generic、other 或 unknown）、可用性 `zram_available` 及原因 `zram_reason`，不会加载模块。修改需要 root 和 CAP_SYS_ADMIN，容器内即使有此权限也禁止修改。非 systemd 环境跳过 zram、THP 持久化和 OOM 保活。可选 `--with-earlyoom` 默认关闭，需已有 /usr/bin/earlyoom，不自动安装软件包。

独立配置 sysctl 和 THP，使用 systemd OOM 调整保护 SSH 和受管服务，无需重启这些服务。请妥善保管 `/var/lib/adam/memory-state.json` 以便恢复。卸载 Adam 时先停业务服务，再清理内存优化，包括对托管文件的本地修改。状态损坏或无法安全停用交换空间时，禁用 Adam 的内存服务并提示手动清理。若 `/etc/sysctl.d/99-z-adam-memory.conf` 等托管文件已被修改，先核对内容，确认丢弃修改时可执行 `adam tune memory remove --force`。doctor 和 fleet 报告交换空间压力、优先级、换核就绪状态、服务状态、实时 OOM 评分和配置偏差。fleet 只报告建议型内存告警，不因此阻断升级。`/swapfile.adam` 和 `/var/lib/adam/memory-backups` 应由 root 持有，权限分别为 0600 和 0700。四个子命令均支持无凭证 `--json`（schema 1）。

### 调优中的 SSH 密钥登录

**保留当前会话和救援控制台**，先在云安全组开放新 TCP 端口。运行 `adam tune ssh` 查看实际监听、socket/服务状态、生效认证、密钥指纹和防火墙（仅查看用 `--status`）。选择 1 只改端口，2 复用 root 公钥只禁密码，3 两者一起，4 查看或导入公钥，5 回滚备份。新端口限 22 或 1024–65535。CLI 只有指定 `--disable-password` 才禁密码。单独导入密钥立即生效。

可粘贴 OpenSSH 公钥或用 `--key-file PATH`、`--key-file -`。支持 Ed25519、ECDSA P-256/384/521、安全密钥 Ed25519/ECDSA 和至少 2048 位 RSA。低于 3072 位的 RSA 须另行确认或指定 `--allow-weak-key`。已有受限密钥不能去掉限制重复导入。

```console
adam --non-interactive --yes tune ssh --stage prepare --port 2222 --disable-password --key-file /root/admin.pub
ssh -o PreferredAuthentications=publickey -p 2222 root@SERVER_IP
adam tune ssh --stage commit --backup-dir /var/lib/adam/backups/ssh-TIMESTAMP-ID
adam tune ssh --rollback --backup-dir /var/lib/adam/backups/ssh-TIMESTAMP-ID
```

准备阶段保留原端口和认证，校验 sshd、放行新端口，改端口时将 socket 激活迁移到 SSH 服务。在另一终端实际验证密钥登录成功后，才可输入 `CONFIRM` 或使用打印出的备份目录执行 commit。**即使指定 --yes 也不会自动提交**。独立 systemd 定时器或 OpenRC 看门狗约 180 秒后自动回滚，也可手动执行 rollback。备份目录 `/var/lib/adam/backups/ssh-*/` 的清单记录文件摘要、权限、服务状态和网络变更。

提交时校验最终策略和监听。准备阶段可选 `--close-old-firewall-ports`，验证通过后才删除 UFW/firewalld 的旧 TCP 端口显式放行规则。请先检查 nftables/iptables 拒绝策略。SELinux 改端口需要 semanage。Adam 检查 Include 与 Match，适用时前置托管 drop-in，冲突时拒绝继续。本机 banner 无法证明云网络放行或私钥匹配。

### REALITY 可选服务器认证

新建使用 REALITY 的 Vision、XHTTP 节点（含上下行分离）时，ML-DSA-65 后量子认证**默认关闭**。可在 `adam xray add` 后加 `--mldsa on` 或在向导中开启。已有节点保持原设置。使用 `adam xray edit TAG --mldsa on` 或 `--mldsa off`（编辑菜单第 6 项）切换后，请重新导入链接。关闭会移除服务端种子和验签公钥。开启会使链接明显变长，部分伪装站点可能握手失败。此开关不影响 X25519MLKEM768。

### REALITY Vision 的 VLESS 回落

默认关闭。仅在 REALITY 握手认证成功后，Xray 才能将不匹配的 VLESS 首包转发给可信的明文 TCP 服务。普通浏览器和未通过 REALITY 认证的连接仍转到原 [REALITY target](https://xtls.github.io/config/transports/reality.html)。此选项不改变该目标、XHTTP 路由、分享链接或客户端导出。

```console
adam xray add --type vision --tag web --port 443 --sni example.org --fallback 127.0.0.1:8080
adam xray edit web --fallback '[::1]:8081' --fallback-xver 1
adam xray edit web --fallback off
```

可在 Vision 新建向导或编辑菜单第 **7** 项配置。指定目标会替换回落列表，编辑时省略该参数则保留原配置。仅在接收端支持 PROXY protocol 时随目标指定 `--fallback-xver`（默认 0 关闭，1 文本，2 二进制）。Caddy 快捷选项使用已启用的 HTTP 站点，连接本机回环地址，xver 为 0，原请求 Host 须匹配站点域名。Adam 不为目标开放防火墙端口，也不托管后端，请单独检查后端是否可用。

### XHTTP 上下行分离

运行 `adam xray add`，选择 **3 → XHTTP CDN**。默认上传、下载均经过 CDN。在分离选项中选 **2**，上传直连源站，下载通过 CDN 的 HTTPS 入口。分享链接会暴露源站地址。客户端须支持 Xray `downloadSettings` 或 Mihomo `xhttp-opts.download-settings`，旧客户端可能忽略下载线路。

```text
adam xray add --type xhttp-cdn --domain cdn.example.com --client-port 443 --upload-host 192.0.2.9 --port 2053 --cert /etc/letsencrypt/live/cdn.example.com/fullchain.pem --key /etc/letsencrypt/live/cdn.example.com/privkey.pem
```

源站 IP 或未开启代理的域名须允许客户端直连 2053 端口。将 CDN 的 443 端口回源到同一个 Xray 监听端口，保留路径并关闭缓存和缓冲。两条线路都以 CDN 域名作为 SNI，请提供覆盖该域名且客户端信任的证书。关闭分离后仍可选择自动自签或明文回源。若域名已接入 CDN 且源站证书匹配，`xhttp-tls` 也可使用相同的命令行参数。

新建 CDN/TLS 节点默认单次 POST 上限为 1,000,000 字节，发包最小间隔 20 毫秒，服务端 stream-up 间隔 30 秒。创建时可追加 `--xhttp-tuning '{"scMaxEachPostBytes":524288,"xmux":{"maxConnections":0,"maxConcurrency":12}}'` 覆盖默认值。连接数和并发数限制只能有一个大于零。XMUX 默认使用 3 条连接，不限制连接复用次数，最多 800 次请求，复用时长 2,400 秒，保活间隔 30 秒。修改端口或轮换路径后请重新导入链接。

#### 双入口分离

在 XHTTP CDN 向导中选择 **3–6**，依次对应下表四种组合。默认行为保持不变。

| 路线 | 上传 | 下载 | 分享链接公开的信息 |
| --- | --- | --- | --- |
| `cdn-cdn` | CDN | CDN | 两个 HTTPS 入口 |
| `cdn-reality` | CDN | REALITY | 下载直连地址 |
| `reality-cdn` | REALITY | CDN | 上传直连地址 |
| `reality-reality` | REALITY | REALITY | 两个直连地址 |

```text
adam xray add --tag pair --type xhttp-cdn --route cdn-reality --domain edge.example.com --port 2053 --client-port 443 --download-host 192.0.2.9 --download-listen 8443 --sni target.example.com
adam xray relay pair
```

请替换示例地址，REALITY 伪装站点须在 443 端口支持 TLS 1.3 和 HTTP/2。第一条命令在同一主机创建两个 RAW 入口，分别终止 TLS 或 REALITY，再通过 Linux 抽象 Unix 套接字转到**同一个 XHTTP 入站**。两条线路都使用 HTTP/2。请保留相同路径，关闭 CDN 缓存和缓冲，各自回源到相应监听端口。另一台 VPS 可以透传 TCP 到主机。第二条命令仅打印 HAProxy 示例，不会修改远端。

`--port` 和 `--download-listen` 是不同的本机端口。公网入口使用 `--upload-host`、`--client-port`、`--download-host` 和 `--download-port` 设置。REALITY 默认跟随监听端口，CDN 默认使用 443。下载域名可以通过 `--download-sni` 单独指定。CDN 边缘节点需要可信证书，回源 SNI 应与 `--domain` 匹配。严格验证回源证书时请指定 `--cert` 和 `--key`。双 REALITY 不需要证书，两个入口共用密钥和 short IDs。

请使用支持 XHTTP 分离下载的 Xray 或 Mihomo。已实测 Xray 26.11.9 和 Mihomo 1.19.35。导出 sing-box 和 Surge 时会提示并跳过双入口节点。开启额外 VLESS 加密或 ML-DSA 验证时，Mihomo 导出也会提示并跳过该节点。

---

## 仓库目录结构与开发协作

Go 管理器位于 `core/`，负责菜单、服务配置、维护、证书、备份与实机 `adam apply`。初始化系统、包管理器、Certbot 和 acme.sh 作为外部工具运行。使用 acme.sh 的 DNS 插件前需安装 acme.sh。TCPFit 为可选功能，调用上游发布的程序。Go 生成供 `openrc-run` 读取的服务声明，以及直接调用 Adam 的 crontab 条目。

- `core/cmd/adam/` 包含命令行入口与菜单。
- `core/internal/` 包含协议管理与共享系统模块。
- `core/internal/i18n/en.tsv` 是 Go 内嵌的中英双语词典。
- `core/contract/` 通过 Docker 在 Debian 12、Rocky 9 与 Alpine 3.22 上运行十组黑盒测试。
- `core/cmd/repotool/` 负责构建、格式检查和准备发行文件，包括 v8.9 更新桥接文件。

```sh
go -C core run ./cmd/repotool lint
go -C core vet ./...
go -C core test -race ./...
go -C core run ./cmd/repotool build /tmp/adam-build
ADAM_CONTRACT_IMAGES="debian:12-slim rockylinux:9 alpine:3.22" go -C core test -count=1 -v -timeout=20m ./contract -run '^TestContracts$'
```

---

## 文件位置

| 路径 | 内容 |
| --- | --- |
| `/usr/local/bin/{adam,zt,pz,cxpz,cq}` | 指向 `adam-core` 的入口 |
| `/usr/local/bin/adam-core` | 原生安装器安装的静态 Go 管理器 |
| `/etc/nowhere/` | Nowhere 配置、密钥、证书 |
| `/etc/snell/` | Snell 主配置；附加端口配置在 `ports/` 下 |
| `/opt/adam-xray/`、`/etc/adam-xray/` | 独立 Xray 二进制、节点配置、转发规则与证书 |
| `/etc/adam-realm/` | Realm 合并配置与规则元数据 |
| `/etc/adam-caddy/`、`/etc/adam-cloudflared/` | Caddy 反代站点与 Cloudflare Tunnel 配置 |
| `/etc/adam/` | 自动维护设置、语言偏好、告警推送配置（`notify.env`，`0600`）与调优原始配置备份 |
| `/var/log/adam-maintain.log` | 保活自愈与自动更新事件日志（`0600`） |

---

## 注意事项

- **Nowhere v3.6.1 兼容性**：Portal、Vector、Egress、分享链接及 `nowhere fingerprint` 两端必须配置完全相同的 `morph`、`grade`（默认 `core` / `full`）与 `cipher`（默认 `aes` / `chacha`），没有协商也没有回退。上游 `v3.6.0` 引入 UDP Socket Extension（UDP 线协议与 `v3.5.x` 及更早版本不互通）并将 Morph 默认值从 `full` + `chacha` 切换为 `core` + `aes`；`v3.6.1` 新增直连 UDP 每流 LRU 缓存且与 `v3.6.0` 完全互通。跨越 `v3.6.0` 升级时请同步升级所有节点与客户端。
- **REALITY 客户端兼容性**：较新的 Xray 版本要求客户端握手带 `X25519MLKEM768`（并支持可选 ML-DSA-65 `pqv` 验签），旧客户端可能超时。请使用较新的 Xray 内核客户端，或在安装 Xray 时固定旧版本。
- **NTP 时钟同步**：REALITY 已启用 `"maxTimeDiff": 60000`（容忍 ±60 秒偏差），可使用 `adam doctor` 检查时钟同步。
- **云厂商安全组**：脚本只管理本机防火墙（`ufw` / `firewalld`），云厂商控制台的安全组需要自行放行端口。

---

## 致谢

本项目基于或参考了以下开源项目：

- [NodePassProject/Nowhere](https://github.com/NodePassProject/Nowhere) — Nowhere 协议
- [NodePassProject/Anywhere](https://github.com/NodePassProject/Anywhere) — Nowhere 客户端
- [chikacya/nowhere-sh](https://github.com/chikacya/nowhere-sh) — Nowhere 部署脚本
- [Surge Snell](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell) — Snell 协议
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — Xray 内核
- [zhboner/realm](https://github.com/zhboner/realm) — Realm 端口转发
- [caddyserver/caddy](https://github.com/caddyserver/caddy) & [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) — 域名反代与内网穿透
- [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) — 防火墙、Fail2ban 与 VLESS 入站的设计参考
- [Eric86777/vps-tcp-tune](https://github.com/Eric86777/vps-tcp-tune) — Snell 保活与系统调优的设计参考
- [Kylin010/tcpfit](https://github.com/Kylin010/tcpfit) — TCP 调优

## 许可证

[AGPL-3.0](LICENSE)

## 免责声明

本脚本仅供学习与合法用途，请遵守所在地区的法律法规。使用本脚本造成的任何后果由使用者自行承担。
