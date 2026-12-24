# 家庭网络备忘（`home-note`）

这是纯静态页面（`kind: "page"`、`arch: "any"`）示例插件，零后台进程、零内存占用、零内联 `<script>`（严格满足 `web_ui.static_dir` 纯静态约束与 `script-src 'self'` CSP）。编辑 [index.html](assets/index.html) 即可自定义页面内容，菜单入口由 [manifest.json](manifest.json) 的 `web_ui.mount` 控制；如需调用 `ZTEPlusSDK.context()` 或 `ZTEPlusSDK.toast()`，请将脚本置于外部 `app.js` 中（参考 [ui-starter](../ui-starter/)）。

## 打包与离线验证

```sh
cd src/zteplus
go build -o /tmp/rpkg ./cmd/rpkg

# 1. 本地未签名快速打包（可直接上传测试）
/tmp/rpkg pack -dir ../../plugins/home-note -out /tmp/home-note.rpkg
python3 -I ../../tools/verify_rpkg.py --in /tmp/home-note.rpkg

# 2. 可选签名打包
/tmp/rpkg keygen -key /tmp/page.key -pub /tmp/page.pub
/tmp/rpkg pack -dir ../../plugins/home-note -key /tmp/page.key -out /tmp/home-note-signed.rpkg
python3 -I ../../tools/verify_rpkg.py --pub /tmp/page.pub --in /tmp/home-note-signed.rpkg
```

完整规范见 [RPKG v1 契约](../../docs/design/RPKG-V1.md)。
