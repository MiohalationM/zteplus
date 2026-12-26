"""Verify a backup produced by tools/backup.py.

Checks: non-empty manifest integrity & coverage, required artifacts for the
selected backup mode, config container decode + byte-exact re-encode,
plugin archive end-to-end readability & safe extraction layout, real device
facts validation, and (with --live) live SSH reachability.
Exit code 0 only when every check passes.
"""
import argparse
import hashlib
import json
import os
import posixpath
import subprocess
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zte_cfg  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SSH_USER = os.environ.get("ROUTER_SSH_USER", "root")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_manifest(manifest_path):
    entries = {}
    malformed = []
    with open(manifest_path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2 or len(parts[0]) != 64:
                malformed.append("line %d malformed" % lineno)
                continue
            digest, name = parts
            entries[name] = digest.lower()
    return entries, malformed


def _is_excluded_credential_name(name):
    norm = (name[2:] if name.startswith("./") else name).rstrip("/")
    base = posixpath.basename(norm)
    return base == "stock-web.cred" or base.startswith(".stock-web.cred.tmp-")


def _unsafe_archive_name(name):
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return True
    if _is_excluded_credential_name(name):
        return True
    norm = name[2:] if name.startswith("./") else name
    parts = [p for p in norm.split("/") if p]
    if not parts or ".." in parts:
        return True
    return norm != "Plugin" and not norm.startswith("Plugin/")


def _unsafe_archive_link(member):
    if not (member.issym() or member.islnk()):
        return False
    target = member.linkname or ""
    if not target or target.startswith("/") or "\\" in target or "\x00" in target:
        return True
    norm = member.name[2:] if member.name.startswith("./") else member.name
    if member.islnk():
        resolved = posixpath.normpath(target)
    else:
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(norm), target))
    if _is_excluded_credential_name(resolved):
        return True
    parts = [p for p in resolved.split("/") if p]
    return ".." in parts or not (resolved == "Plugin" or resolved.startswith("Plugin/"))


def inspect_plugin_archive(tar_path):
    """Read tar.gz end-to-end and check path safety + expected Plugin/ layout."""
    names = []
    unsafe = []
    nested_plugin = []
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            names.append(name)
            norm = name[2:] if name.startswith("./") else name
            parts = [p for p in norm.split("/") if p]
            if (_unsafe_archive_name(name) or member.isdev() or member.isfifo()
                    or _unsafe_archive_link(member)):
                unsafe.append(name)
            if len(parts) >= 2 and parts[0] == "Plugin" and parts[1] == "Plugin":
                nested_plugin.append(name)
            if member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    while fh.read(65536):
                        pass
    return names, unsafe, nested_plugin


def validate_device_facts(facts):
    if not isinstance(facts, dict):
        return False, "device.json is not an object"
    host = facts.get("host")
    if not isinstance(host, str) or not host.strip():
        return False, "missing host"
    verinfo = facts.get("verinfo", "")
    has_version = (
        (isinstance(facts.get("softVersion"), str) and bool(facts["softVersion"].strip()))
        or (isinstance(verinfo, str) and "softVersion=" in verinfo)
    )
    has_hw = any(
        isinstance(facts.get(k), str) and bool(facts[k].strip())
        for k in ("uname", "boardtype", "mtd")
    )
    if not has_version:
        return False, "missing softVersion in device facts"
    if not has_hw:
        return False, "missing hardware/kernel identity (uname/boardtype/mtd)"
    return True, host


def verify_backup_dir(
    backup_dir,
    mode="full",
    live=False,
    host="192.168.5.1",
    bind_addr="",
    ssh_user=DEFAULT_SSH_USER,
    ssh_key="",
    ssh_port=22,
    output=None,
):
    results = []

    def emit(line):
        if output is not None:
            output.append(line)
        else:
            print(line)

    def check(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        emit("%-34s %s %s" % (name, "PASS" if ok else "FAIL", detail))

    manifest_path = os.path.join(backup_dir, "manifest.sha256")
    check("manifest exists", os.path.isfile(manifest_path))
    if not os.path.isfile(manifest_path):
        return results, 2

    entries, malformed = parse_manifest(manifest_path)
    check("manifest non-empty & well-formed", bool(entries) and not malformed,
          "; ".join(malformed) if malformed else ("%d entries" % len(entries)))

    bad = []
    real_dir = os.path.realpath(backup_dir)
    for name, digest in entries.items():
        if (os.path.isabs(name) or "\\" in name or "\x00" in name
                or ".." in name.split("/")):
            bad.append(name + " unsafe path")
            continue
        path = os.path.realpath(os.path.join(real_dir, name))
        try:
            inside = os.path.commonpath([real_dir, path]) == real_dir
        except ValueError:
            inside = False
        if not inside:
            bad.append(name + " escapes backup dir")
        elif not os.path.isfile(path):
            bad.append(name + " missing")
        elif sha256_file(path).lower() != digest:
            bad.append(name + " hash mismatch")
    check("manifest hashes", bool(entries) and not bad, "; ".join(bad))

    # Required files depend on backup mode (never silently skip required artifacts)
    cfg = os.path.join(backup_dir, "config.bin")
    has_cfg = os.path.isfile(cfg)
    check("config.bin exists", has_cfg)
    check("config.bin in manifest", "config.bin" in entries)
    if has_cfg:
        with open(cfg, "rb") as fh:
            blob = fh.read()
        try:
            report, xml = zte_cfg.roundtrip_report(blob)
            check("config decode", True, "key_len=%d / %d B xml" % (len(report["key"]), len(xml)))
            check("config re-encode identical", report["byte_identical"])
            plain = os.path.join(backup_dir, "config.xml")
            if os.path.isfile(plain):
                with open(plain, "rb") as pfh:
                    check("config.xml matches decode", pfh.read() == xml)
            telnet = [
                line.strip() for line in xml.decode("utf-8", "replace").splitlines()
                if "TS_Enable" in line or ("LAN" in line and "Enable" in line)
            ]
            check("telnet switches readable", bool(telnet), "%d lines" % len(telnet))
        except Exception as exc:
            check("config decode", False, str(exc))

    facts_path = os.path.join(backup_dir, "device.json")
    has_facts = os.path.isfile(facts_path)
    facts = None
    if mode == "full" or has_facts:
        check("device.json exists", has_facts)
        check("device.json in manifest", "device.json" in entries)
        if has_facts:
            try:
                with open(facts_path, encoding="utf-8") as fh:
                    facts = json.load(fh)
                ok, detail = validate_device_facts(facts)
                check("device facts valid", ok, detail)
            except Exception as exc:
                check("device facts valid", False, str(exc))

    tar_path = os.path.join(backup_dir, "plugin.tar.gz")
    has_tar = os.path.isfile(tar_path)
    expects_tar = bool(
        isinstance(facts, dict) and isinstance(facts.get("plugin_paths"), list) and facts["plugin_paths"]
    )
    if expects_tar or has_tar or ("plugin.tar.gz" in entries):
        check("plugin.tar.gz exists", has_tar)
        check("plugin.tar.gz in manifest", "plugin.tar.gz" in entries)
        if has_tar:
            try:
                names, unsafe, nested_plugin = inspect_plugin_archive(tar_path)
                check("plugin archive readable", bool(names), "%d entries" % len(names))
                check("plugin archive paths safe", not unsafe and not nested_plugin,
                      "; ".join(unsafe[:3] + nested_plugin[:3]))
                has_ssh = any(
                    n.lstrip("./").startswith(("Plugin/ssh32", "Plugin/apps/ssh32"))
                    for n in names
                )
                check("ssh artifacts present in archive", has_ssh)
            except Exception as exc:
                check("plugin archive readable", False, str(exc))

    if live:
        key_path = ssh_key or os.path.join(ROOT, "keys", "be5100_ed25519")
        cmd = ["ssh"]
        if bind_addr:
            cmd.extend(["-b", bind_addr])
        cmd.extend([
            "-i", key_path,
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + os.path.join(ROOT, "keys", "known_hosts"),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "-p", str(ssh_port),
            "%s@%s" % (ssh_user, host),
            "id -u; test -s /Plugin/ssh32/host_ed25519 && echo hostkey_ok; netstat -ln | grep -c ':22'",
        ])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        ok = proc.returncode == 0 and proc.stdout.startswith("0")
        check("live ssh reachable as uid0", ok, proc.stdout.strip().replace("\n", " | "))

    failed = [r for r in results if not r[1]]
    emit("\n%d checks, %d failed" % (len(results), len(failed)))
    return results, (0 if not failed else 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--mode", choices=("full", "config-only"), default="full",
                    help="full requires config.bin + device.json (+ plugin.tar.gz if recorded); "
                         "config-only verifies pre-install stock web config backups")
    ap.add_argument("--live", action="store_true", help="also compare against the running device")
    ap.add_argument("--host", default="192.168.5.1")
    ap.add_argument("--bind-addr", default="", help="optional local source IP for SSH (-b)")
    ap.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    ap.add_argument("--ssh-key", default=os.path.join(ROOT, "keys", "be5100_ed25519"))
    ap.add_argument("--ssh-port", type=int, default=22)
    args = ap.parse_args()

    _, rc = verify_backup_dir(
        args.dir,
        mode=args.mode,
        live=args.live,
        host=args.host,
        bind_addr=args.bind_addr,
        ssh_user=args.ssh_user,
        ssh_key=args.ssh_key,
        ssh_port=args.ssh_port,
    )
    return rc


if __name__ == "__main__":
    sys.exit(main())
