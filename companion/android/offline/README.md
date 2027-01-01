# Android 文件导出检查

在已有 JDK 和 Kotlin 编译器的电脑进入 `companion/android`。离线测试只读写内存和临时测试包，无需 Android SDK 或设备。

```sh
out=$(mktemp -d)
kotlinc app/src/main/java/io/zteplus/companion/VerifiedExport.kt app/src/main/java/io/zteplus/companion/ExternalBackupHelper.kt offline/VerifiedExportTest.kt -include-runtime -d "$out/check.jar" &&
  java -jar "$out/check.jar"
```

用例覆盖完整复制、未知和错误长度、读取失败、末尾截断、等长损坏和中途取消。系统文件选择、授权和应用生命周期需在 Android 实机另验。

- 取消选择或取消保存，工具箱提示已取消。强制回收进程后重新进入，提示上次操作未完成，要求重新选择位置。
- 选择可回读的文件提供方，完整写入后回读并比较长度和 SHA-256。只写、只读或回读内容不完整时不显示成功。失败文件由机主核对后清理。
- 取消系统升级安装器，再次进入工具箱时版本未变，提示未确认升级。不得自动重试。
- 重启后只留待核对的文件阶段和安装前版本号。文件路径、URL、授权信息与文件内容不写入恢复标记。
