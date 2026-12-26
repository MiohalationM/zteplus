"""Full device backup for BE5100 (ZXSLC SR7100).

Collects everything needed to rebuild the current state:
  config.bin          factory configuration container (Type-4, encrypted)
  config.xml          optional decoded plaintext configuration (only with --write-plaintext)
  plugin.tar.gz       /Plugin subtrees we created (ssh32, apps/ssh32, zteplus, ...)
  device.json         model / firmware / kernel / partitions / modules / ffe / 4B8 DB metadata
  manifest.sha256     checksums of every artifact
  RESTORE.md          ordered restore procedure for this snapshot

Everything is read-only on the device: HTTP export + `ssh <cmd>` only.
Usage:
  python tools/backup.py --host 192.168.5.1 --password "$ROUTER_PW" \
      --ssh-user "$ROUTER_SSH_USER" --ssh-key keys/be5100_ed25519 --label 4b8-baseline
"""
import argparse
import hashlib
import http.client
import io
import json
import os
import posixpath
import subprocess
import sys
import tarfile
import tempfile
import time
from http.cookies import SimpleCookie
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class Router:
    """Minimal read-only ZTE ZXSLC web-admin HTTP client for backup export."""

    def __init__(self, host, port=80, timeout=20):
        self.host = host
        self.port = port
        self.origin = "http://%s%s" % (host, "" if port == 80 else ":%d" % port)
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)
        self.cookies = {}
        self.token = None

    def request(self, path, form=None, body=None, content_type=None):
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Origin": self.origin,
            "Referer": self.origin + "/",
            "Connection": "keep-alive",
            "Accept": "*/*",
        }
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())
        if form is not None:
            form = dict(form)
            if self.token:
                form.setdefault("_sessionTOKEN", self.token)
                form.setdefault("sessToken", self.token)
            body = urlencode(form).encode()
            content_type = "application/x-www-form-urlencoded"
        if content_type:
            headers["Content-Type"] = content_type
        self.conn.request("POST" if body is not None else "GET", path, body=body, headers=headers)
        resp = self.conn.getresponse()
        data = resp.read()
        for name, value in resp.getheaders():
            low = name.lower()
            if low == "set-cookie":
                c = SimpleCookie(value)
                self.cookies.update({k: i.value for k, i in c.items()})
            elif low in ("x_xsrf_token", "x-xsrf-token"):
                self.token = value
        return resp.status, dict(resp.getheaders()), data

    def login(self, password, user="admin"):
        self.request("/")
        _, _, data = self.request("/?_type=loginsceneData&_tag=login_token_json")
        info = json.loads(data)
        self.token = info.get("_sessionToken")
        digest = hashlib.sha256((password + info.get("logintoken", "")).encode()).hexdigest()
        _, _, data = self.request(
            "/?_type=loginData&_tag=login_entry",
            form={
                "Username": user,
                "Password": digest,
                "action": "login",
                "Frm_Logintoken": "",
                "captchaCode": "",
            },
        )
        try:
            reply = json.loads(data)
        except Exception:
            return {"ok": False, "raw": data[:400].decode("utf-8", "replace")}
        if reply.get("sess_token"):
            self.token = reply["sess_token"]
        return {
            "ok": bool(reply.get("login_need_refresh") or reply.get("sess_token")),
            "reply_keys": sorted(reply.keys()),
            "loginErrMsg": reply.get("loginErrMsg"),
            "sess_token_present": bool(reply.get("sess_token")),
        }

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SSH_USER = os.environ.get("ROUTER_SSH_USER", "root")
PLUGIN_PATHS = [
    "/Plugin/ssh32",
    "/Plugin/apps/ssh32",
    "/Plugin/apps/zteplus",
    "/Plugin/zteplus",
    "/Plugin/netd",
    "/Plugin/lab",
]

DEVICE_CMDS = {
    "uname": "uname -a",
    "cmdline": "cat /proc/cmdline",
    "cpuinfo": "cat /proc/cpuinfo",
    "mtd": "cat /proc/mtd",
    "meminfo": "cat /proc/meminfo",
    "mounts": "cat /proc/mounts",
    "modules": "cat /proc/modules",
    "verinfo": (
        "for f in softVersion othersoftVersion bootVersion otherbootVersion "
        "fwdescription verdate hardVersion; do printf '%s=' $f; "
        "timeout -t 2 cat /proc/zte/verinfo/$f; done"
    ),
    "boardtype": "cat /proc/capability/boardtype",
    "ffeinfo": "cat /proc/zte/sys/ffe/ffeinfo",
    "ffe_npu_cap": "cat /proc/zte/sys/ffe/npu/npu_cap",
    "net_rules": "ip rule; echo ---; ip -4 addr",
    "iptables": "iptables -V; echo ---; iptables -S | sed -n '1,60p'",
    "plugin_info": "sendcmd 1 DB p PluginInfo 2>/dev/null",
    "lxc_info": "sendcmd 1 DB p LXCInfo 2>/dev/null",
    "upgrade_switches": (
        "sendcmd 1 DB p CloudServer 2>/dev/null "
        "| grep -E 'AutoUpgrade|ScheduledUpgrade|TimerSwitch|UpgradeUserCfgEn' "
        "| grep -v 'TLSPW'"
    ),
}


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _normalised_member_name(name):
    norm = name[2:] if name.startswith("./") else name
    return norm


EXCLUDED_CREDENTIAL_PATTERNS = (
    "stock-web.cred",
    ".stock-web.cred.tmp-*",
)


def is_excluded_credential_member(name):
    """Return True for isolated local credential files that must never enter
    /Plugin archives or cold backups."""
    norm = _normalised_member_name(name).rstrip("/")
    base = posixpath.basename(norm)
    return base == "stock-web.cred" or base.startswith(".stock-web.cred.tmp-")


def build_plugin_tar_cmd(existing_paths):
    rel_paths = [p.lstrip("/") for p in existing_paths]
    excludes = " ".join("--exclude='%s'" % pat for pat in EXCLUDED_CREDENTIAL_PATTERNS)
    return "cd / && tar %s -czf - %s 2>/dev/null" % (excludes, " ".join(rel_paths))


def _safe_plugin_member(member):
    """Reject traversal, absolute/backslash names, devices, FIFOs, isolated
    credential files, and links that escape the Plugin/ subtree. The ORIGINAL
    member.name is inspected before any `./` stripping."""
    name = member.name
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    if is_excluded_credential_member(name):
        return False
    norm = _normalised_member_name(name)
    parts = [p for p in norm.split("/") if p]
    if not parts or ".." in parts:
        return False
    if norm != "Plugin" and not norm.startswith("Plugin/"):
        return False
    if member.isdev() or member.isfifo():
        return False
    if member.issym() or member.islnk():
        target = member.linkname or ""
        if not target or target.startswith("/") or "\\" in target or "\x00" in target:
            return False
        norm = _normalised_member_name(name)
        if member.islnk():
            # Hardlink targets are archive-root relative.
            resolved = posixpath.normpath(target)
        else:
            base = posixpath.dirname(norm)
            resolved = posixpath.normpath(posixpath.join(base, target))
        if is_excluded_credential_member(resolved):
            return False
        resolved_parts = [p for p in resolved.split("/") if p]
        if ".." in resolved_parts or not (
                resolved == "Plugin" or resolved.startswith("Plugin/")):
            return False
    return True


def validate_tar_archive(archive_path):
    """Validate that a downloaded tar.gz is readable end-to-end and safe."""
    with open(archive_path, "rb") as stream:
        return _validate_tar_stream(stream)


def save_plugin_archive(archive_path, data):
    entries = _validate_tar_stream(io.BytesIO(data))
    tmp = tempfile.NamedTemporaryFile(dir=os.path.dirname(archive_path), delete=False)
    try:
        with tmp:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, archive_path)
    except BaseException:
        os.unlink(tmp.name)
        raise
    return entries


def _validate_tar_stream(stream):
    entries = []
    with tarfile.open(fileobj=stream, mode="r:gz") as tf:
        for member in tf.getmembers():
            if is_excluded_credential_member(member.name):
                raise ValueError("sensitive credential entry in archive: %s" % member.name)
            if not _safe_plugin_member(member):
                raise ValueError("unsafe entry in archive: %s" % member.name)
            if member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    while fh.read(65536):
                        pass
            entries.append(member.name)
        # tarfile can stop at the tar end marker before gzip checks its CRC.
        while tf.fileobj.read(65536):
            pass
    if not entries:
        raise ValueError("plugin archive is empty")
    return entries


def build_ssh_base_cmd(host, user, key, bind_addr="", port=22):
    cmd = ["ssh"]
    if bind_addr:
        cmd.extend(["-b", bind_addr])
    cmd.extend([
        "-i", key,
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=" + os.path.join(ROOT, "keys", "known_hosts"),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-p", str(port),
        "%s@%s" % (user, host),
    ])
    return cmd


def ssh(host, user, key, command, timeout=90, bind_addr="", port=22):
    cmd = build_ssh_base_cmd(host, user, key, bind_addr=bind_addr, port=port) + [command]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        encoding="utf-8", errors="replace",
    )
    return proc.returncode, proc.stdout, proc.stderr


def ssh_bytes(host, user, key, command, timeout=180, bind_addr="", port=22):
    cmd = build_ssh_base_cmd(host, user, key, bind_addr=bind_addr, port=port) + [command]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def render_restore_md(label, user, host, dest, has_plaintext=False):
    plaintext_note = (
        "Plaintext `config.xml` contains Wi-Fi keys and the Telnet password — never publish it."
        if has_plaintext else
        "Plaintext `config.xml` was not written (default safe mode); decode `config.bin` locally only when needed."
    )
    return """# Restore procedure — {label}

1. Keep `config.bin`, `plugin.tar.gz`, and `device.json` together.
2. Verify snapshot offline before touching the device:
   `python tools/verify_backup.py --dir "{dir}"`
3. (Optional / only when rolling back factory DB settings — will overwrite newer Wi-Fi/WAN changes):
   Web UI → 系统 → 备份配置 → 恢复用户配置 → `config.bin` → device reboots (~2 min).
4. Inspect archive layout before extracting (entries are rooted at `Plugin/...`, so extract from `/`, NOT `/Plugin`):
   `tar tzf plugin.tar.gz | head`
   Then restore over SSH (if SSH is not yet running after a reset, start `/Plugin/ssh32/start.sh` via LAN Telnet first):
   `ssh {user}@{host} 'cd / && tar xzf -' < plugin.tar.gz`
5. Start SSH / services:
   `ssh {user}@{host} /Plugin/ssh32/start.sh`
   (On 4B8, verify `PluginInfo` autostart row for `/Plugin/apps/ssh32/start.sh` is intact.)
6. Re-verify live device:
   `python tools/verify_backup.py --dir "{dir}" --live`
   `python tools/health_check.py --live`

Note: Physical Reset resets `/usercfg` to factory defaults, and does not guarantee clearing `/Plugin`.
{plaintext_note}
""".format(label=label, user=user, host=host, dir=dest, plaintext_note=plaintext_note)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.5.1")
    ap.add_argument("--bind-addr", default="", help="optional local source IP for SSH (-b)")
    ap.add_argument("--password", default=os.environ.get("ROUTER_PW", ""),
                    help="web admin password (or set ROUTER_PW)")
    ap.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    ap.add_argument("--ssh-key", default=os.path.join(ROOT, "keys", "be5100_ed25519"))
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--label", default=time.strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--out", default=os.path.join(ROOT, "backups"))
    ap.add_argument("--write-plaintext", action="store_true",
                    help="also write decoded plaintext config.xml (sensitive; off by default)")
    args = ap.parse_args()
    if not args.password:
        ap.error("--password or ROUTER_PW is required")

    dest = os.path.join(args.out, args.label)
    if os.path.exists(dest):
        raise SystemExit("refusing to overwrite existing backup dir: " + dest)
    os.makedirs(dest)

    facts = {"label": args.label, "host": args.host, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z")}

    # 1) configuration container over HTTP (read-only export)
    router = Router(args.host)
    login = router.login(args.password)
    facts["web_login"] = login
    if not login.get("ok"):
        raise SystemExit("web login failed")
    router.request("/?_type=vueData&_tag=vue_loadprevent_data", form={"sessToken": router.token})
    time.sleep(0.5)
    boundary = "----backup" + os.urandom(8).hex()
    body = ("--%s\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n\r\n--%s--\r\n"
            % (boundary, boundary)).encode()
    status, _, config_bin = router.request("/?_type=vueData&_tag=do_download_usercfg", body=body,
                                           content_type="multipart/form-data; boundary=" + boundary)
    if status != 200 or not config_bin:
        raise SystemExit("config.bin download failed (status=%s, bytes=%d)" % (status, len(config_bin)))
    cfg_path = os.path.join(dest, "config.bin")
    with open(cfg_path, "wb") as fh:
        fh.write(config_bin)
    facts["config_bin_bytes"] = len(config_bin)

    # 2) decode the container in memory to verify codec + roundtrip (plaintext only on opt-in)
    try:
        import zte_cfg
        report, xml = zte_cfg.roundtrip_report(config_bin)
        if args.write_plaintext:
            with open(os.path.join(dest, "config.xml"), "wb") as fh:
                fh.write(xml)
        facts["config_codec"] = {
            "key_len": len(report["key"]),
            "iv_len": len(report["iv"]),
            "chunk": report["chunk_size"],
            "xml_bytes": len(xml),
            "roundtrip_identical": report["byte_identical"],
        }
    except Exception as exc:
        facts["config_codec"] = {"error": str(exc)}

    # 3) /Plugin subtrees over SSH
    probe_code, _probe_out, probe_err = ssh(
        args.host, args.ssh_user, args.ssh_key, "true",
        bind_addr=args.bind_addr, port=args.ssh_port,
    )
    if probe_code != 0:
        raise SystemExit("SSH probe failed (rc=%d): %s"
                         % (probe_code, (probe_err or "").strip()[:300]))
    existing = []
    for path in PLUGIN_PATHS:
        code, out, err = ssh(
            args.host, args.ssh_user, args.ssh_key,
            "test -d %s && echo YES || echo NO" % path,
            bind_addr=args.bind_addr, port=args.ssh_port,
        )
        if code != 0:
            raise SystemExit("SSH probe failed for %s (rc=%d): %s"
                             % (path, code, (err or "").strip()[:300]))
        if out.strip() == "YES":
            existing.append(path)
    facts["plugin_paths"] = existing
    if existing:
        archive = os.path.join(dest, "plugin.tar.gz")
        code, out, err = ssh_bytes(
            args.host, args.ssh_user, args.ssh_key,
            build_plugin_tar_cmd(existing),
            bind_addr=args.bind_addr, port=args.ssh_port,
        )
        if code != 0 or not out:
            raise SystemExit("plugin archive transfer failed (rc=%s, stderr=%s)" % (code, err[:200]))
        entries = save_plugin_archive(archive, out)
        facts["plugin_tar_bytes"] = os.path.getsize(archive)
        facts["plugin_tar_entries"] = len(entries)

    # 4) device facts
    for name, cmd in DEVICE_CMDS.items():
        code, out, err = ssh(
            args.host, args.ssh_user, args.ssh_key, cmd,
            bind_addr=args.bind_addr, port=args.ssh_port,
        )
        facts[name] = out.strip()[:20000] if code == 0 else {"error": err.strip()[:400]}

    # 5) ssh facts (use ld-linux.so.3 when present for 32-bit ARM Dropbear on
    # aarch64 kernels such as SR7410/SR7100, falling back cleanly without
    # polluting stdout with a failed probe error).
    code, out, _ = ssh(
        args.host, args.ssh_user, args.ssh_key,
        "if [ -x /lib/ld-linux.so.3 ]; then "
        "/lib/ld-linux.so.3 --library-path /kmodule/lib:/lib "
        "/Plugin/ssh32/dropbearkey -y -f /Plugin/ssh32/host_ed25519 2>&1; "
        "else /Plugin/ssh32/dropbearkey -y -f /Plugin/ssh32/host_ed25519 2>&1; fi; "
        "echo ---; /lxc/lxclower/bin/busybox sha256sum /Plugin/ssh32/dbd/authorized_keys 2>/dev/null "
        "|| sha256sum /Plugin/ssh32/dbd/authorized_keys 2>/dev/null; "
        "echo ---; netstat -ln | grep ':22'",
        bind_addr=args.bind_addr, port=args.ssh_port,
    )
    facts["ssh"] = out.strip()

    with open(os.path.join(dest, "device.json"), "w", encoding="utf-8") as fh:
        json.dump(facts, fh, ensure_ascii=False, indent=2)

    # 6) RESTORE.md
    restore = render_restore_md(
        args.label, args.ssh_user, args.host, dest,
        has_plaintext=args.write_plaintext,
    )
    with open(os.path.join(dest, "RESTORE.md"), "w", encoding="utf-8") as fh:
        fh.write(restore)

    # 7) manifest
    manifest = []
    for name in sorted(os.listdir(dest)):
        path = os.path.join(dest, name)
        if os.path.isfile(path) and name != "manifest.sha256":
            manifest.append("%s  %s" % (sha256_file(path), name))
    with open(os.path.join(dest, "manifest.sha256"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(manifest) + "\n")

    print("backup written:", dest)
    for line in manifest:
        print("  " + line)
    print("config codec:", facts.get("config_codec"))


if __name__ == "__main__":
    main()
