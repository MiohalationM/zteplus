# Web 控制台外观解耦与 `ztheme` v1 契约

本契约定义了 ZTEPlus Web 控制台（`web/`）的展示层解耦架构，使视觉改版、主题皮肤、本地背景图与未来可选的静态皮肤包完全与业务组件、路由器状态和网络数据解耦。

---

## 1. 核心原则

1. **零路由器开销**：所有皮肤、配色、圆角、排布密度、材质偏好与自定义背景图均保存在用户当前浏览器本地（`localStorage` + `IndexedDB`），**零占用路由器闪存与内存**，不触发路由器端配置写入。
2. **纯声明式、零脚本**：主题配置文件（`.ztheme.json`）严格限定为白名单 JSON 字段与安全十六进制色值，绝不允许脚本、HTML、SVG、CSS 表达式或外部 URL。
3. **明暗模式与外观解耦**：`zteplus-theme`（`system` / `light` / `dark`）与 `zteplus-appearance-v1`（皮肤/圆角/密度/材质）独立存储，切换配色不覆盖用户的系统跟随偏好。
4. **状态语义色独立**：红、绿、琥珀等运维告警状态色始终保持独立，换肤不削弱故障与安全状态识别度。
5. **不放宽 CSP**：保持 `img-src 'self' data:; script-src 'self';`，本地背景图经浏览器 Canvas 重编码剥离 EXIF 后存于 IndexedDB，展示时转为 `data:` URL。

---

## 2. 语义 Token 分层

`web/src/style.css` 保留全部现有语义颜色变量（`--bg`、`--panel`、`--inset`、`--text`、`--primary*` 等），并固化 4 个外观维度：

| 维度 | `documentElement` 属性 | 枚举值 | 控制的语义 Token |
| :--- | :--- | :--- | :--- |
| 配色皮肤 | `data-skin` | `default` / `jade` / `indigo` / `amber` / `graphite` / `custom` | `--primary`、`--primary-hover`、`--primary-text`、`--primary-soft`、`--on-primary`、`--nav-active`、`--nav-active-text`、`--focus`、`--selection` |
| 圆角风格 | `data-radius` | `sharp` / `normal` / `round` | `--radius-card`、`--radius-control`、`--radius-inset` |
| 排布密度 | `data-density` | `normal` / `compact` | `--gap`、`--pad` |
| 表面材质 | `data-surface` | `solid` / `glass` | `--card-bg`、`--sidebar-bg`、`--card-blur` |

- 主题切换揭幕动画独立使用 `--reveal-radius`（与卡片圆角完全隔离）。
- 首屏加载由 `web/public/theme.js` 同步恢复 `data-theme` 与 `zteplus-appearance-v1`，防止白屏闪烁。

---

## 3. `ztheme` v1 文件契约（`.ztheme.json`）

- 文件上限：**`2048 B`（2 KiB）** UTF-8 JSON。
- 字段严格白名单：`v`（必须为 `1`）、`skin`、`radius`、`density`、`surface`，以及仅当 `skin === "custom"` 时必填的 `accent: { light, dark }`（必须匹配 `^#[0-9a-fA-F]{6}$`）。
- 导入端从已校验字段重新构造对象，拒绝任何未知字段、未知版本、CSS 注入字符或超限文件；导出文件绝不包含本地背景图、登录凭据或导航偏好。
- 未来若在大容量或 USB 机型上开放只读静态皮肤包，直接复用同一解析器（`web/src/appearance.ts`），背景资源作为独立受限图片文件提供。

---

## 4. 浏览器本地背景图约束（`web/src/wallpaper.ts`）

- **按需加载**：仅当用户启用背景图或打开「自定义外观」时动态加载模块，未设置背景图的用户零加载开销。
- **输入与压缩预算**：原图仅接受 `image/jpeg`、`image/png`、`image/webp`，上限 `6 MiB` 与 `1600 万像素`（解码前先读文件头尺寸）；Canvas 缩放至长边 `≤ 1600 px`，优先 WebP（回退 JPEG）压缩至 `≤ 256 KiB` 并自动剥离 EXIF。
- **可读性保护**：仅作用于已登录 `.shell` 独立背景层（不影响登录页），叠加可调暗化遮罩（`0–75%`）与柔和模糊（`0–20 px`），弹窗、表单输入框与告警条保持高可读实色。
- **隐私模式降级**：IndexedDB 不可用时仅在本次打开期间内存预览，绝不回退写入 `localStorage`。

---

## 5. 插件 iframe SDK 联动

`src/zteplus/internal/server/assets/rpkg-bridge.js`（与 `src/zteplus/cmd/rpkg/assets/rpkg-bridge.js` 保持逐字节一致）会在同源嵌入场景下将主面板的 `data-zp-skin` 及 `--zp-primary` / `--zp-primary-text` / `--zp-primary-soft` / `--zp-on-primary` / `--zp-radius-card` 镜像到插件 `documentElement`（监听 `['data-theme', 'data-skin', 'data-radius', 'data-accent']`）。

- 旧插件与自定义变量插件零破坏；
- 新插件只需在 `<html>` 上声明 `data-zp-follow` 即可通过 `rpkg-theme.css` 自动跟随主面板配色与圆角。
