# iPerf3 `.rpkg` 示范模板

演示按需启停诊断服务与 `network.lan_ports` 声明：
- 仅在需要内网测速时手动点击「启动」，`restart: "never"` 避免后台常驻；
- 在手机/电脑端运行 `iperf3 -c 192.168.5.1 -P 4` 即可直接测速；
- 测完点击「停止」或「卸载」，进程与日志零残留。

## 打包步骤

将静态链接的 ARM64 `iperf3` 二进制通过 `-main` 传入打包器：

```bash
cd src/zteplus
go run ./cmd/rpkg pack \
  -dir ../../plugins/iperf3 \
  -main /path/to/iperf3-static-arm64 \
  -out /tmp/iperf3-arm64.rpkg
```
