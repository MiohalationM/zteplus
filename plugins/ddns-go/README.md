# ddns-go `.rpkg` 示范模板

演示如何**零胶水代码**把任意现成 ARM64 静态二进制打包成 `.rpkg` 插件：
- 通过 `ui-schema.json` 自动生成表单，敏感字段自动打码保存；
- 启动前宿主自动将 `templates/config.yaml` 渲染到 `${RPKG_CONFIG_DIR}/config.yaml`；
- 进程直接使用路由器 `/etc/ssl/certs` 访问 HTTPS API，stdout/stderr 实时呈现在插件日志弹窗；
- 宿主通过 `/api/v1/rpkg-ui/ddns-go/` 反代插件本机 `127.0.0.1:9876` Web 后台。

## 打包步骤

1. 从 [ddns-go Releases](https://github.com/jeessy2/ddns-go/releases) 下载 `linux_arm64` 静态二进制并解压出 `ddns-go`；
2. 打包（可选附加 `-key publisher.key` 签名）：

```bash
cd src/zteplus
go run ./cmd/rpkg pack \
  -dir ../../plugins/ddns-go \
  -main /path/to/ddns-go-linux-arm64 \
  -out /tmp/ddns-go-arm64.rpkg
```

3. 在 ZTEPlus Web 面板「插件 → 导入 .rpkg」上传即可（无需公钥也可直接安装本地包）。
