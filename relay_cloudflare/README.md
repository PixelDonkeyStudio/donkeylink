# DonkeyLink Relay on Cloudflare / Cloudflare 盲中继

The relay is a blind mailbox: agents long-poll outbound, phones/AI
clients post ciphertext envelopes, messages expire in 5 minutes.
It cannot read pairings, tokens, files or tasks (E2E in the clients).

中继是盲邮箱：电脑主动向外长轮询，手机/AI 只投密文，5 分钟过期。
它看不到配对、令牌、文件和任务（端到端加密在客户端）。

## Deploy / 部署

```bash
python relay_cloudflare/build_worker.py   # inject phone page
cd relay_cloudflare
npx wrangler login                        # once
npx wrangler deploy
```

Then either:

- use the `*.workers.dev` URL it prints, or
- uncomment the custom-domain route in `wrangler.toml`
  (`relay.pixeldonkeystudio.com`) and deploy again.

Put the final URL in DonkeyLink desktop **Settings → Relay server**.
Desktop default is `https://relay.pixeldonkeystudio.com`.

把最终地址填进桌面版 **设置 → 中继服务器**（默认已是
`https://relay.pixeldonkeystudio.com`）。

## Self-host instead / 自托管

```bash
PYTHONPATH=src python -m donkeylink relay --host 0.0.0.0 --port 8790
```

Put HTTPS in front (Caddy/nginx/Cloudflare Tunnel) before exposing it;
the pairing QR fragment and metadata deserve TLS even though payloads
are end-to-end encrypted. 正式暴露前套 HTTPS。
