# DonkeyLink 详细规格 / Detailed Specification

## 定位 / Positioning
让 AI 安全指挥本地电脑：扫码配对、不开端口、权限你定、随时撤销。需要完整组网时一键开启私有网络。
Let AI safely command your local computer: scan to pair, no open ports, you set permissions, revoke anytime. Turn on private networking with one click when needed.

不克隆 MuseLink/Tailscale 专有实现。Independent design; no cloning proprietary implementations.

## 功能 / Features
1. 配对 Pairing: QR+6位码, 单次短时, 机器名确认 / QR + 6-digit code, single-use, confirm machine name.
2. 权限预设 Presets: 只看 Read-only / 写代码 Code / 工作室 Studio / 主人全权 Owner (二次确认).
3. 文件 Files: 白名单工作区 list/read/write/search, 防路径逃逸 / allowlisted workspace, anti-escape.
4. 任务 Tasks: 队列、取消、超时、日志、幂等 / queue, cancel, timeout, logs, idempotent.
5. 本地服务 Services: llama.cpp/Ollama/ComfyUI/Unity 探活与窄代理 / health + narrow proxy, localhost only.
6. MCP Bridge: 白名单工具、哈希 pinning、防变脸 / allowlist, hash pinning, rug-pull alert.
7. OpenCode 桥接: 任务投递、worktree、结果回传, merge 人工 / task dispatch, worktree, results, human merge.
8. 私有组网 Mesh (可选): NetBird/Headscale 一键编排 / optional one-click mesh.
9. 安全 Security: 端到端加密、Relay 只转发密文、设备撤销、Kill Switch、审计哈希链 / E2E, blind relay, revoke, kill switch, audit chain.
10. 屏幕 Screen (后置): 默认关, 单独授权限时 / off by default, explicit timed grant.
11. 更新 Updates: 签名、回滚 / signed, rollback.
12. 双语 Bilingual: EN/中文界面文档.

## 安装 / Install (傻瓜 Foolproof)
Windows: 下载签名 .exe → 双击 → 下一步 → 完成。托盘出现图标。
Download signed .exe → double-click → Next → Finish. Tray icon appears.
macOS: .dmg 拖入 Applications → 打开 → 允许 (公证).
Linux: .deb/.rpm/AppImage 一键.

无需: 开端口、改路由器、填 IP、写配置。No port forwarding, router changes, IPs, or config files.

## 设置 / Setup (3步 / 3 steps)
1. 打开 DonkeyLink, 显示二维码 / Open, QR shows.
2. 手机/控制台扫码, 确认机器名 / Scan, confirm name.
3. 选权限预设, 点完成 / Pick preset, Done.
健康检查自动: 连接、延迟、GPU、本地服务、权限、审计。
Auto health check: connection, latency, GPU, services, permissions, audit.

高级 Advanced: 开启私有网络一键; 自托管一条命令 Compose; 局域网 mDNS。
One-click mesh; self-host one command; LAN mDNS.

## 安全默认 / Safe defaults
默认只读、任意 Shell 关、删除/付款/发布须批准、截图不离开机器。
Read-only default, shell off, destructive/payment/publish need approval, screenshots stay local.

## MVP
Windows + 托管 Relay 先行, 1-2周原型, 4-6周 Beta, 6-10周收费版。
Windows + hosted relay first.

## 五道保险 / Five safeguards (2026-12-21 主人令“加”)

功能够猛，缺的是出事怎么办。五道保险第一版必须有，原型已实现核心逻辑
（`src/donkeylink/safeguards.py`，37 测试），生产版接签名/Relay/托盘。
Features are not the gap; failure handling is. Core logic is in the
prototype (37 tests); production wires signing/relay/tray.

### 1. 恢复 Recovery（设备丢了）
- 一键撤销全部设备，旧令牌立刻作废，待配对码一并作废。
- 离线恢复码 8 个，单次使用，只显示一次，只存盐哈希；猜错 10 次锁定。
- 用恢复码 = 撤销全部 + 冻结，然后在本地屏幕重新配对。
- 没有客服重置：能帮你重置的人就是后门。恢复码和机器都丢，只能本地重配。
- Revoke-all kills every token at once. 8 single-use offline recovery
  codes, shown once, salted-hash storage, lockout after 10 guesses.
  No support reset — that would be a backdoor.

### 2. 回滚 Rollback（更新坏了）
- 更新分阶段：下载 → 哈希校验 → 协议兼容检查 → 验签 → 激活 → 健康检查。
- 健康检查失败自动回滚上一版；降级只能走回滚槽，不许任意降级。
- 协议版本号写死支持集，新版客户端不能把旧电脑锁在外面。
- 生产版：签名更新（Windows 代码签名 / macOS 公证）、自动回滚、旧版兼容。
- Staged updates: hash, protocol, signature, health check, automatic
  rollback. Downgrades only via the rollback slot.

### 3. 重连 Reconnect（断网/休眠/重启）
- 指数退避 + 抖动重连；电脑睡眠醒来自动重连。
- 离线队列：断网排队、恢复续跑、幂等键去重；重启后 in-flight 回到
  pending 同键重试（at-least-once，接收端按幂等键去重），不重复执行、
  不悄悄丢任务。
- 看门狗心跳：假死判定，宿主进程自动拉起；开机自启默认开（设置可关）。
- Backoff reconnect, idempotent offline queue surviving restarts,
  watchdog heartbeat, launch-at-startup.

### 4. 杀软误报 Antivirus false positives
- 远程控制类软件最容易被 Defender/Gatekeeper 拦；傻瓜安装第一步不能死。
- 安装包必须代码签名（Windows）+ 公证（macOS），发布 SHA256，官网
  HTTPS 下载，积累签名信誉。
- 安装前信任预检：哈希不一致/未签名/未公证直接拦并说明；绝不教用户关杀软。
- Signed + notarized installers, published hashes, HTTPS source.
  Pre-install trust check blocks unsigned/tampered packages.
  Never tell users to disable antivirus.

### 5. 滥用 Abuse（Relay 成本/提示注入/权限过期）
- 按设备限速（令牌桶）；Relay 每日流量配额 + 单块上限，大文件走直连
  （组网/局域网），不烧中继账单；异常自动限流。
- 提示注入：文件/网页/MCP 返回内容默认不可信，只能生成待批准请求；
  危险动作（删除/发布/付款/改权限）永远主人二次批准，批准单次过期。
- 权限过期传播：完全放行最长 24 小时、本地定死，服务端强制到期，
  所有设备同时失效，不只是界面倒计时。
- 大文件冲突：写入带期望哈希，双边改同一文件报冲突，不悄悄覆盖；
  断点续传/限额在生产版传输层。
- 资源保护：常驻扫描可设但限强度（≤25% CPU），定时扫描默认；
  机器忙（游戏/渲染）自动让 GPU。
- Per-device rate limit, relay byte quota, big files direct,
  untrusted content never authorizes, owner approval single-use,
  full-access expiry enforced server-side on all devices.

### 配套 / Supporting
- 零遥测默认；一键诊断包先脱敏、用户确认才发。
- 隐私写清：数据存哪、留多久、怎么删（PIPEDA/GDPR）。
- 供应链：SBOM、依赖锁定、NetBird 等组件许可证边界（AGPL 不乱改乱卖）。
- 最大风险仍是范围膨胀：核心先只做连接、权限、任务、审计 + 五道保险。
