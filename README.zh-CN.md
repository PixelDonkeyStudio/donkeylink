# DonkeyLink — All-in-One 本地 AI

**让 AI 安全指挥你的本地电脑。扫码即连，剩下的它自己配。**
[English](README.md) · [官方网站](https://pixeldonkeystudio.com/)

![DonkeyLink 演示：配对、逃逸被拦、MCP 变脸报警、一键冻结、审计通过](assets/demo.svg)

```bash
git clone https://github.com/PixelDonkeyStudio/donkeylink && cd donkeylink && python demo.py
```

核心免费开源（MIT）· 零依赖，Python ≥ 3.10 · 69 项测试 ·
默认只读 · 不开端口 · 随时撤销

扫码配对、不开端口、权限你定、随时撤销。
可运行的 Agent 网关：二维码配对、权限预设、白名单文件/任务、
带防变脸 pinning 的 MCP 桥、哈希链审计日志，以及**盲中继 +
端到端加密远程通道**（X25519 + ChaCha20-Poly1305）。
零依赖，Python ≥ 3.10。

> 丑话说前面：远程走你部署的中继（一条命令，或 Cloudflare，
> 见 [relay_cloudflare/](relay_cloudflare/README.md)）；桌面版默认
> `https://relay.pixeldonkeystudio.com`。签名正式安装包与可选
> 私有组网仍在路线图。本机演示服务禁止暴露到局域网/公网。

## 现在能打的

- **配对** — 扫桌面版二维码（或输入 6 位单次码，5 分钟过期）。
  机器名确认、尝试锁定、令牌只显示一次（只存哈希）、设备可撤销。
  权限在本地生成配对码时定死（默认只读），配对设备不能提升。
- **远程（盲中继 + 端到端加密）** — 电脑只向外长轮询，不开入站端口；
  手机/AI 客户端连中继。中继只存几分钟密文信封，看不到配对、令牌、
  文件和任务。令牌绑定设备 X25519 公钥（偷令牌没用），请求防重放，
  配对重启不丢。手机端是中继托管的网页（扫码→配对→状态/文件）；
  AI 客户端用命令行/库。
- **权限预设** — 只看 / 写代码 / 工作室 / 主人全权，按 scope 强制
  （`file.write`、`task.run`、`mcp.call`…）。默认只读思维，永不给 Shell。
- **文件网关** — 只许一个白名单工作区：列/读/写/搜，路径规范化，
  `../` 与符号链接逃逸全拦，覆盖已有文件须显式批准。没有删除操作。
- **任务运行器** — 白名单程序解析为可信绝对路径（工作区里同名程序会被拒），
  argv 数组（绝不拼 shell），超时/取消/输出上限、任务按设备隔离。丑话：
  白名单里有解释器（python）就等于以你的用户身份任意执行代码，不是沙箱——
  `task.run` 只给可信设备。
- **MCP 桥** — 白名单本地工具，定义 SHA-256 pinning；工具定义一变
  立即隔离并审计报警（防变脸）。
- **服务探活** — 只探本机 llama.cpp / Ollama / ComfyUI / Unity 端口。
- **安全** — Kill Switch 一键冻结（只剩状态可看和撤销设备）；append-only
  哈希链审计（防篡改可检出、无密钥锚定），密钥自动脱敏。
  2026-12-21 已交叉审查。
- **五道保险**（`safeguards.py`，规格见 [SPEC.md](SPEC.md)）—
  1) **恢复**：8 个单次离线恢复码（只显示一次、盐哈希存储、猜错锁定）；
  用一个即撤销全部设备并冻结。没有客服重置——那就是后门。
  2) **回滚**：更新分阶段校验哈希/协议/签名；健康检查失败自动回滚；
  降级只能走回滚槽。
  3) **重连**：指数退避重连；幂等离线队列重启不丢、不重复执行；
  看门狗心跳。
  4) **杀软信任**：安装前预检拦未签名/未公证/哈希不一致的包；
  绝不关杀软安装。
  5) **防滥用**：按设备限速、Relay 流量配额（大文件走直连）、
  外部内容永不授权危险动作（主人批准、单次过期）、完全放行
  24 小时内服务端强制到期全设备同时失效、文件写入冲突检测。
  共 69 项测试。

## 一分钟试跑

```bash
python demo.py                 # 本地网关演示
python demo_remote.py          # 中继 + 扫码配对 + 远程文件操作
python -m unittest discover -s tests -v
PYTHONPATH=src python -m donkeylink relay --port 8790        # 盲中继
PYTHONPATH=src python -m donkeylink serve --workspace . --machine my-pc \
    --relay-url http://127.0.0.1:8790    # 打印二维码 + 配对链接
PYTHONPATH=src python -m donkeylink remote pair --payload '<配对链接>' --name Lina
PYTHONPATH=src python -m donkeylink remote call --method status
```

## 桌面版（真接线，不是样机）

```bash
PYTHONPATH=src python -m donkeylink app        # 桌面窗口
python installer/install.py                    # 傻瓜式每用户安装
pip install "donkeylink[desktop]"              # 托盘支持（pystray+Pillow）
```

真窗口接真后端：配对码+权限选择、设备列表撤销、审批收件箱、服务探活、
审计日志、紧急冻结、完全放行红色倒计时横幅+收回授权、恢复码、诊断包。
设置持久化并实时生效——外观跟随系统/白天/夜晚、界面语言（默认英语；
简体中文、日本語、한국어、Français、Español、Português (Brasil)，
全界面切换）、开机自启（Windows Run 注册表 / macOS LaunchAgent /
Linux XDG）、关闭最小化到托盘、通知、完全放行时长（1/8/24 小时）、
常驻或定时安全扫描。关于页挂官网 https://pixeldonkeystudio.com/ 。
安装器原型与签名构建脚本在 [installer/](installer/README.md)。
丑话：未签名原型会触发 SmartScreen/Gatekeeper，绝不关杀软；
无 pystray 时托盘退化为最小化。总览显示配对二维码与中继连接状态；
设置 → 中继服务器填盲中继地址（留空 = 仅本机）。

## 界面语言

UI 样机（`ui/donkeylink-ui-mockup.html`）默认 **English**；在
设置 → 常规 → 界面语言切换：English、简体中文、日本語、한국어、
Français、Español、Português (Brasil)。
外观（同一设置卡）：**跟随系统**（默认）、白天（浅色）、夜晚（深色）——
全界面一起切换，选择会被记住。

## 路线图

1. 托管中继运营（防滥用、可用性）+ 手机端打磨
2. 签名傻瓜安装包（Windows 先行）、自动更新
3. OpenCode 桥接（投任务、worktree、人工 merge）
4. 可选一键私有组网；macOS/Linux 对齐

独立设计，与 MuseLink、Tailscale 无关。MIT 许可证。PixelDonkeyStudio 出品 — 官方网站 https://pixeldonkeystudio.com/
