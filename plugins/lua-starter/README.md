# `lua-starter` — 零编译轻量社区插件模板

演示如何基于官方统一公共底座 **`zteplus-box v2.6.0+`** 开发免 Go 编译的轻量社区插件（打包仅约 `4 KiB`）：

- `manifest.json`：声明 `arch: "any"` 与 `requires_pkg` 指向 `zteplus-box >= 2.6.0`（仅用基础能力可填 `>= 2.5.0`），现网面板支持一键自动链式安装与升级。
- `bin/run.sh`：自动通过 `$RPKG_DEP_BIN` / `$RPKG_SHARED_BOX` 拉起底座内置的 `lua` 安全沙箱（亦支持直接调用 `httpd` / `proxy` / `qr` / `fetch` / `json` / `kv` / `notify` 7 个零脚本微工具）。
- `app/main.lua`：示范内置 `zte.http.serve_admin`、`zte.kv`、`zte.fs`（含 `usb_available()` / `runtime_available()`）、`zte.host`（正确解析 `{ok, devices}` 响应并上报指标摘要）与 `zte.timer`，并在顶部注释给出 Go 层安全反代 `proxies`/`set_proxy`（含受控 `websocket`）、管理端 SSE `sse`/`sse_publish`、32 KiB 固定缓冲流式上传下载 `uploads`/`file_usb`、网络探活 `zte.net`、宿主 SSE `zte.host.on_event` 与二维码 `zte.qr` 的即用配方与所需清单声明。
- `web/`：使用 `/api/v1/rpkg-sdk/` 原生亮暗色主题与桥接（零外链，遵守 CSP）。

## 打包命令

```bash
chmod +x bin/run.sh
tar czf lua-starter-1.1.0-any.rpkg manifest.json bin/run.sh app/main.lua web/index.html web/app.js
```
