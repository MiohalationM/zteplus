# 插件界面官方模板（`ui-starter`）

无需打包前端框架、无需任何外链 CDN 或字体，只需在插件的 `web/index.html` 中引入两行宿主机 SDK，即可获得与 ZTEPlus v2 原生一致的视觉风格、亮暗主题同步和无双滚动条 iframe 自适应高度。

## 最小接入（2 行）

```html
<link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">
<script src="/api/v1/rpkg-sdk/bridge.js" defer></script>
```

为满足宿主机 CSP（`script-src 'self'`），请将脚本写在独立文件（例如 `app.js`）中，避免内联 `<script>`。

## SDK 能力说明

1. **`/api/v1/rpkg-sdk/theme.css`**
   - 同步 ZTEPlus v2 亮暗色设计变量（`--bg`、`--panel`、`--inset`、`--field`、`--primary`、`--green`、`--amber`、`--red`、`--violet` 等）。
   - 在 iframe 内（`html[data-embedded="1"]`）自动透明去留白，避免卡片套卡片；独立打开时自动使用页背景与居中最大宽度 `1120px`。
   - 常用布局与组件类：`.stack`、`.row`、`.wrap`、`.between`、`.grid`、`.card`、`.card-head`、`.inset`、`.btn`（`primary` / `danger` / `ghost`）、`.badge`（`green` / `blue` / `teal` / `amber` / `red` / `violet` / `muted`）、`.tabs`、`.toggle`、`.metrics` / `.metric`、`.table`、`.hint`（`amber` / `red` / `blue`）、`.empty`。
2. **`/api/v1/rpkg-sdk/bridge.js`**
   - 自动检测是否嵌入 iframe 并写入 `document.documentElement.dataset.embedded = "1"`。
   - 自动同步父窗口 `data-theme`，不可访问或未设置时回退到 `prefers-color-scheme`，并监听变化。
   - 通过 `ResizeObserver` + `requestAnimationFrame` 向同源父窗口发送 `{ type: 'zteplus-rpkg-height', height }`。
   - 暴露 `window.ZTEPlusSDK`：
     - `apiBase()`：返回当前插件路径 `/api/v1/rpkg-ui/<id>`（独立打开时为空字符串）。
     - `api(path, opts)`：附带同源凭证发起请求并自动解析 JSON / 文本；`/api/` 开头路径直连宿主 API，其余路径自动拼接到 `apiBase()`。
     - `context(force)`：读取 `/api/v1/rpkg-sdk/context`（含 `version`、`vendor`、`hw_tier`、`lan_bridge`、`usb_present`、`usb_connected`、`usb_bound` 等跨品牌环境上下文；默认缓存，`force = true` 时强制刷新）。
     - `toast(message, tone)`：嵌入面板时向父窗口发送统一风格提示消息（`tone` 支持 `'ok'` / `'err'` 等，独立打开时不抛错）。
     - `syncHeight()`：在动态展开/收起内容后主动触发一次高度同步。

> **本地零路由器预览**：使用 `cd src/zteplus && go run ./cmd/rpkg dev -dir <你的插件目录>` 即可在本机验证 `script-src 'self'` CSP、`ZTEPlusSDK.context()` 与 `ZTEPlusSDK.toast()`。

## 复制使用

将本目录下的 [index.html](index.html) 与 [app.js](app.js) 复制到插件的 `web/` 目录，并在 `manifest.json` 中配置 `web_ui.static_dir: "web"` 即可开始定制。
