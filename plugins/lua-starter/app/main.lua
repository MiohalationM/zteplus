-- ZTEPlus 社区轻量插件模板（基于官方公共底座 zteplus-box v2.6.0+）
-- 零 Go 编译，单包约 4 KiB，独立进程与 cgroup 隔离。
--
-- 可按需启用的底座能力示例（反代、管理端 SSE 与文件流式传输在 Go 层处理不阻塞 Lua；fetch/net/host 同步返回）：
--   1. 安全反代内网设备（支持可选 websocket = true，默认关闭）：
--      在 serve_admin 传 proxies = { ["/modem"] = { target = "http://192.168.1.1", strip_prefix = true, rewrite_host = true, cookie_jar = true } }
--      或在保存设置后调用 zte.http.set_proxy("/modem", { target = "...", strip_prefix = true, websocket = true })
--   2. 管理端实时 SSE 推送（仅 serve_admin，最多 4 客户端、20s 心跳）：
--      在 serve_admin 传 sse = "/api/events"，在业务处调用 zte.http.sse_publish({ online = last_count }, "status")
--   3. USB 流式上传与断点续传下载（32 KiB 固定缓冲直写，文件不进 Lua；需在 manifest 声明 requires.storage = "usb_preferred" 或 "usb_required"）：
--      在 serve_admin 传 uploads = { { path = "/api/upload", target = "usb", dir = "inbox", max_bytes = 200*1024*1024 } }
--      并在 handler 返回 { status = 200, file_usb = rel, download_name = "file.bin" }
--   4. 轻量网络探活与唤醒：
--      zte.net.probe_tcp({ { host = "192.168.1.1", port = 80, name = "modem" } }, 2000) / zte.net.tls_info("example.com") / zte.net.wol("AA:BB:CC:DD:EE:FF")
--   5. 宿主只读遥测桥与 SSE（按需在 manifest.host_api 追加对应权限：traffic:read / dns:read / system:read / events:sub）：
--      zte.host.traffic() / zte.host.dns() / zte.host.system() / zte.host.on_event(function(ev) ... end)
--   6. 纯 Go 二维码与 TOTP：
--      zte.qr.data_uri("https://example.com") / zte.crypto.totp_verify(secret, code)

local last_count = 0

local function count_online_devices(resp)
  if type(resp) ~= "table" then
    return 0
  end
  local list = type(resp.devices) == "table" and resp.devices or resp
  local online = 0
  for i = 1, #list do
    local d = list[i]
    if type(d) == "table" and (d.online == true or d.online == nil) then
      online = online + 1
    end
  end
  return online
end

local function refresh_summary()
  local devs, err = zte.host.devices()
  if not err and type(devs) == "table" then
    last_count = count_online_devices(devs)
    local note = zte.kv.get("note") or "运行中"
    zte.host.summary(string.format("在线设备 %d 台 · %s", last_count, note), {
      devices = tostring(last_count),
      usb = zte.fs.usb_available() and "ready" or "none",
    })
  end
end

refresh_summary()
zte.timer.every(60000, refresh_summary)

zte.http.serve_admin({
  web_dir = "web",
  handler = function(req)
    if req.path == "/api/state" and req.method == "GET" then
      return {
        status = 200,
        json = {
          runtime_version = zte.version,
          device_count = last_count,
          note = zte.kv.get("note") or "",
          lan_ip = zte.env.RPKG_LAN_IP or "",
          usb_available = zte.fs.usb_available(),
          runtime_dir_available = zte.fs.runtime_available(),
        },
      }
    end
    if req.path == "/api/note" and req.method == "POST" then
      local body, err = zte.json.decode(req.body)
      if err or type(body) ~= "table" then
        return { status = 400, json = { error = "无效的 JSON 请求" } }
      end
      local note = tostring(body.note or "")
      local ok, serr = zte.kv.set("note", note)
      if not ok then
        return { status = 500, json = { error = serr or "保存失败" } }
      end
      refresh_summary()
      return { status = 200, json = { ok = true, note = note } }
    end
    return { status = 404, json = { error = "not found" } }
  end,
})
