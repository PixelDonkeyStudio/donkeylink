# DonkeyLink 原型 — 让 AI 安全指挥你的本地电脑

[English](README.md)

扫码配对、不开端口、权限你定、随时撤销。
这是 Agent 网关核心的**可运行原型**：配对、权限预设、白名单文件/任务、
带防变脸 pinning 的 MCP 桥、哈希链审计日志。零依赖，Python ≥ 3.10。

> 丑话说前面：原型只跑进程内 / 本机回环。托管 Relay、端到端加密、
> 签名安装包、二维码界面、可选私有组网（NetBird/Headscale 编排）
> 已写进规格但**还没做**。演示服务禁止暴露到局域网/公网。

## 现在能打的

- **配对** — 6 位单次码、5 分钟过期、机器名确认、尝试锁定、
  令牌只显示一次（只存哈希）、设备可撤销。
- **权限预设** — 只看 / 写代码 / 工作室 / 主人全权，按 scope 强制
  （`file.write`、`task.run`、`mcp.call`…）。默认只读思维，永不给 Shell。
- **文件网关** — 只许一个白名单工作区：列/读/写/搜，路径规范化，
  `../` 与符号链接逃逸全拦，覆盖已有文件须显式批准。没有删除操作。
- **任务运行器** — 只许白名单程序，argv 数组（绝不拼 shell），
  队列、超时、取消、输出上限、幂等键。
- **MCP 桥** — 白名单本地工具，定义 SHA-256 pinning；工具定义一变
  立即隔离并审计报警（防变脸）。
- **服务探活** — 只探本机 llama.cpp / Ollama / ComfyUI / Unity 端口。
- **安全** — Kill Switch 一键冻结（只剩状态可看）；append-only
  哈希链审计，密钥自动脱敏。

## 一分钟试跑

```bash
python demo.py
python -m unittest discover -s tests -v
PYTHONPATH=src python -m donkeylink serve --workspace . --machine my-pc
# 用打印的配对码 POST /pair，拿返回的 Bearer 令牌调用
```

## 界面语言

UI 样机（`ui/donkeylink-ui-mockup.html`）默认 **English**；在
设置 → 常规 → 界面语言切换：English、简体中文、日本語、한국어、
Français、Español、Português (Brasil)。
外观（同一设置卡）：**跟随系统**（默认）、白天（浅色）、夜晚（深色）——
全界面一起切换，选择会被记住。

## 路线图

1. 出站 Relay（只转发密文）+ 端到端加密 + 二维码配对界面
2. 签名傻瓜安装包（Windows 先行）、托盘、自动更新
3. OpenCode 桥接（投任务、worktree、人工 merge）
4. 可选一键私有组网；macOS/Linux 对齐

独立设计，与 MuseLink、Tailscale 无关。MIT 许可证。PixelDonkeyStudio 出品 — 官方网站 https://pixeldonkeystudio.com/
