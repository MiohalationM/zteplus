#!/usr/bin/env python3
"""Composable BusyBox-style Multi-call Binary builder & benchmark PoC for ZTEPlus plugins.

Pure Python 3 stdlib (zero third-party dependencies, Linux + macOS compatible).
Generates a build-tagged Go module from official ZTEPlus plugin repositories,
compiles any chosen subset of applets into a single static binary, optionally
compresses with official xz settings, emits thin .rpkg shim examples, and can
reproduce ARM64 size + Linux smaps_rollup PSS benchmarks.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

RPKG_VERSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}$")


@dataclass(frozen=True)
class AppletSpec:
    name: str
    pkg: str
    repo: str
    cmd_subdir: str
    tag: str
    pure_stdlib: bool
    web_port: int
    status_path: str


OFFICIAL_APPLETS: tuple[AppletSpec, ...] = (
    AppletSpec("lan-speed", "lanspeed", "zteplus-plugin-lan-speed", "lan-speed", "applet_lan_speed", True, 9110, "/api/status"),
    AppletSpec("ddns", "ddns", "zteplus-plugin-ddns", "ddns", "applet_ddns", True, 9112, "/api/status"),
    AppletSpec("home-dns", "homedns", "zteplus-plugin-home-dns", "home-dns", "applet_home_dns", True, 9118, "/api/status"),
    AppletSpec("net-capture", "netcapture", "zteplus-plugin-net-capture", "net-capture", "applet_net_capture", True, 9122, "/api/status"),
    AppletSpec("smart-qos", "smartqos", "zteplus-plugin-smart-qos", "smart-qos", "applet_smart_qos", True, 9120, "/api/state"),
    AppletSpec("tailscale-ui", "tailscaleui", "zteplus-plugin-tailscale", "tailscale-ui", "applet_tailscale_ui", True, 9116, "/api/status"),
    AppletSpec("wg-panel", "wgpanel", "zteplus-plugin-wireguard", "wg-panel", "applet_wg_panel", False, 9114, "/api/status"),
)

APPLET_BY_NAME = {a.name: a for a in OFFICIAL_APPLETS}

PRESETS = {
    "stdlib-5": ["lan-speed", "ddns", "home-dns", "net-capture", "smart-qos"],
    "stdlib-6": ["lan-speed", "ddns", "home-dns", "net-capture", "smart-qos", "tailscale-ui"],
    "all": [a.name for a in OFFICIAL_APPLETS],
}

GO_LDFLAGS = "-s -w -buildid="

DISPATCHER_MAIN_GO = """package main

import (
\t"fmt"
\t"os"
\t"path/filepath"
\t"sort"
)

var applets = map[string]func(){}

func register(name string, fn func()) {
\tapplets[name] = fn
}

func listApplets() []string {
\tnames := make([]string, 0, len(applets))
\tfor k := range applets {
\t\tnames = append(names, k)
\t}
\tsort.Strings(names)
\treturn names
}

func main() {
\tbase := filepath.Base(os.Args[0])
\tif fn, ok := applets[base]; ok {
\t\tfn()
\t\treturn
\t}
\tif len(os.Args) < 2 {
\t\tfmt.Fprintln(os.Stderr, "usage: zteplus-box [--list | --has <applet> | --install <dir> | <applet> [args...]]")
\t\tos.Exit(2)
\t}
\tswitch os.Args[1] {
\tcase "--list":
\t\tfor _, name := range listApplets() {
\t\t\tfmt.Println(name)
\t\t}
\t\treturn
\tcase "--has":
\t\tif len(os.Args) < 3 {
\t\t\tos.Exit(2)
\t\t}
\t\tif _, ok := applets[os.Args[2]]; ok {
\t\t\treturn
\t\t}
\t\tos.Exit(1)
\tcase "--install":
\t\tif len(os.Args) < 3 {
\t\t\tfmt.Fprintln(os.Stderr, "usage: zteplus-box --install <dir>")
\t\t\tos.Exit(2)
\t\t}
\t\tself, err := os.Executable()
\t\tif err != nil {
\t\t\tfmt.Fprintln(os.Stderr, err)
\t\t\tos.Exit(1)
\t\t}
\t\tdest := os.Args[2]
\t\tif err := os.MkdirAll(dest, 0o755); err != nil {
\t\t\tfmt.Fprintln(os.Stderr, err)
\t\t\tos.Exit(1)
\t\t}
\t\tfor _, name := range listApplets() {
\t\t\tlink := filepath.Join(dest, name)
\t\t\t_ = os.Remove(link)
\t\t\tif err := os.Symlink(self, link); err != nil {
\t\t\t\tfmt.Fprintln(os.Stderr, err)
\t\t\t\tos.Exit(1)
\t\t\t}
\t\t}
\t\treturn
\t}
\tname := os.Args[1]
\tfn, ok := applets[name]
\tif !ok {
\t\tfmt.Fprintf(os.Stderr, "zteplus-box: unknown applet %q (available: %v)\\n", name, listApplets())
\t\tos.Exit(127)
\t}
\tos.Args = append([]string{name}, os.Args[2:]...)
\tfn()
}
"""


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def xz_compress(src: Path, dst: Path) -> None:
    with open(dst, "wb") as out:
        res = subprocess.run(
            ["xz", "-T1", "-9e", "--lzma2=dict=2MiB", "--check=crc32", "-c", str(src)],
            stdout=out,
            stderr=subprocess.PIPE,
        )
    if res.returncode != 0:
        raise RuntimeError(f"xz failed: {res.stderr.decode(errors='replace')}")


def parse_applets(spec: str) -> list[AppletSpec]:
    tokens = [t.strip() for t in spec.split(",") if t.strip()]
    if not tokens:
        raise ValueError("empty --applets list")
    chosen: list[str] = []
    for tok in tokens:
        if tok in PRESETS:
            for name in PRESETS[tok]:
                if name not in chosen:
                    chosen.append(name)
        elif tok in APPLET_BY_NAME:
            if tok not in chosen:
                chosen.append(tok)
        else:
            known = ", ".join(list(PRESETS) + list(APPLET_BY_NAME))
            raise ValueError(f"unknown applet or preset {tok!r} (valid: {known})")
    return [APPLET_BY_NAME[name] for name in chosen]


def resolve_repo_dir(plugins_dir: Path, spec: AppletSpec) -> Path:
    short = spec.repo.removeprefix("zteplus-plugin-")
    for candidate in (plugins_dir / spec.repo, plugins_dir / short, plugins_dir / spec.name):
        if (candidate / "cmd" / spec.cmd_subdir).is_dir():
            return candidate
    raise FileNotFoundError(
        f"cannot locate plugin {spec.name!r} under {plugins_dir} "
        f"(checked {spec.repo}/cmd/{spec.cmd_subdir} and {short}/cmd/{spec.cmd_subdir})"
    )


def fetch_repos(plugins_dir: Path, specs: list[AppletSpec], org: str = "MiohalationM") -> None:
    plugins_dir.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        try:
            resolve_repo_dir(plugins_dir, spec)
            continue
        except FileNotFoundError:
            pass
        dest = plugins_dir / spec.repo
        url = f"https://github.com/{org}/{spec.repo}.git"
        print(f"Fetching {url} -> {dest}")
        run_cmd(["git", "clone", "--depth", "1", url, str(dest)])


def rewrite_main_package(src_dir: Path, dst_dir: Path, pkg_name: str) -> None:
    """Copy a plugin's cmd/<name> directory into a library package exposing Main()."""
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True)
    found_main = False
    for item in sorted(src_dir.iterdir()):
        if item.name.endswith("_test.go"):
            continue
        target = dst_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target)
        elif item.suffix == ".go":
            text = item.read_text(encoding="utf-8")
            text = re.sub(r"^package\s+main\b", f"package {pkg_name}", text, count=1, flags=re.M)
            new_text, n = re.subn(r"^func\s+main\s*\(\s*\)", "func Main()", text, count=1, flags=re.M)
            if n:
                found_main = True
                text = new_text
            target.write_text(text, encoding="utf-8")
        else:
            shutil.copy2(item, target)
    if not found_main:
        raise RuntimeError(f"no func main() found in {src_dir}")


def generate_box_module(
    mod_dir: Path,
    plugins_dir: Path,
    specs: list[AppletSpec],
    module_name: str = "zteplus-box",
) -> None:
    if mod_dir.exists():
        shutil.rmtree(mod_dir)
    (mod_dir / "cmd" / "zteplus-box").mkdir(parents=True)
    (mod_dir / "applets").mkdir(parents=True)

    needs_wg = any(not s.pure_stdlib for s in specs)
    if needs_wg:
        wg_repo = resolve_repo_dir(plugins_dir, APPLET_BY_NAME["wg-panel"])
        wg_mod = (wg_repo / "go.mod").read_text(encoding="utf-8")
        wg_mod = re.sub(r"^module\s+\S+", f"module {module_name}", wg_mod, count=1, flags=re.M)
        (mod_dir / "go.mod").write_text(wg_mod, encoding="utf-8")
        go_sum = wg_repo / "go.sum"
        if go_sum.exists():
            shutil.copy2(go_sum, mod_dir / "go.sum")
    else:
        (mod_dir / "go.mod").write_text(f"module {module_name}\n\ngo 1.24\n", encoding="utf-8")

    (mod_dir / "cmd" / "zteplus-box" / "main.go").write_text(DISPATCHER_MAIN_GO, encoding="utf-8")

    for spec in specs:
        repo_dir = resolve_repo_dir(plugins_dir, spec)
        rewrite_main_package(repo_dir / "cmd" / spec.cmd_subdir, mod_dir / "applets" / spec.pkg, spec.pkg)
        reg_go = (
            f"//go:build {spec.tag} || all_applets\n\n"
            "package main\n\n"
            f'import "{module_name}/applets/{spec.pkg}"\n\n'
            f"func init() {{ register({json.dumps(spec.name)}, {spec.pkg}.Main) }}\n"
        )
        (mod_dir / "cmd" / "zteplus-box" / f"reg_{spec.pkg}.go").write_text(reg_go, encoding="utf-8")


def emit_thin_shims(shim_root: Path, specs: list[AppletSpec]) -> None:
    """Emit thin-shim run.sh scripts resolving DEP_BIN -> SHARED_BOX -> BUILTIN_BOX -> fallback."""
    shim_root.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        d = shim_root / spec.name / "bin"
        d.mkdir(parents=True, exist_ok=True)
        run_sh = d / "run.sh"
        run_sh.write_text(
            f"""#!/bin/sh
set -eu
umask 077
# 1. Prefer RPKG v1.1 requires_pkg: zteplus-box runtime binary.
if [ -n "${{RPKG_DEP_BIN:-}}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has {spec.name} >/dev/null 2>&1; then
  export GOMEMLIMIT="${{GOMEMLIMIT:-20MiB}}" GOMAXPROCS="${{GOMAXPROCS:-1}}"
  exec "$RPKG_DEP_BIN" {spec.name} "$@"
fi
# 2. Prefer host-provided shared multi-call binary (avoids duplicate flash/tmpfs/code-page RAM).
if [ -n "${{RPKG_SHARED_BOX:-}}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has {spec.name} >/dev/null 2>&1; then
  export GOMEMLIMIT="${{GOMEMLIMIT:-20MiB}}" GOMAXPROCS="${{GOMAXPROCS:-1}}"
  exec "$RPKG_SHARED_BOX" {spec.name} "$@"
fi
# 3. Prefer compact host binary with built-in pure-stdlib applets.
if [ -n "${{RPKG_BUILTIN_BOX:-}}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has {spec.name} >/dev/null 2>&1; then
  export GOMEMLIMIT="${{GOMEMLIMIT:-20MiB}}" GOMAXPROCS="${{GOMAXPROCS:-1}}"
  exec "$RPKG_BUILTIN_BOX" --applet {spec.name} "$@"
fi
# 4. Fallback path when running as a standalone .rpkg without shared or built-in runtime.
echo "{spec.name}: shared runtime unavailable (install zteplus-box runtime, compact host, or standalone .rpkg)" >&2
exit 1
""",
            encoding="utf-8",
        )
        run_sh.chmod(0o755)


def xz_compress_bytes(raw: bytes) -> bytes:
    """Compress bytes into XZ (CRC32, 2 MiB LZMA2 dict) using Python stdlib lzma."""
    return lzma.compress(
        raw,
        format=lzma.FORMAT_XZ,
        check=lzma.CHECK_CRC32,
        filters=[{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 2 << 20}],
    )


def pack_runtime_rpkg(
    bin_path: Path,
    out_rpkg: Path,
    version: str = "2.1.0",
    arch: str = "arm64",
    xz_path: Path | None = None,
) -> Path:
    """Pack a compiled zteplus-box binary into a deterministic RPKG v1.1 runtime archive."""
    ver = version.strip()
    if not RPKG_VERSION_RE.fullmatch(ver):
        raise ValueError(f"invalid --version {version!r}")
    manifest_arch = arch if arch in ("arm64", "armv5", "any") else "any"
    if xz_path is not None and xz_path.is_file():
        xz_data = xz_path.read_bytes()
    else:
        xz_data = xz_compress_bytes(bin_path.read_bytes())

    entry_xz_rel = "bin/zteplus-box.xz"
    manifest = {
        "format": 1,
        "id": "zteplus-box",
        "name": "ZTEPlus Shared Runtime",
        "version": ver,
        "description": "Shared multi-call Go runtime for ZTEPlus thin plugins",
        "arch": manifest_arch,
        "kind": "runtime",
        "entry": "bin/zteplus-box",
        "entry_mode": "xz_runtime",
        "files": {
            entry_xz_rel: hashlib.sha256(xz_data).hexdigest(),
        },
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")

    out_rpkg.parent.mkdir(parents=True, exist_ok=True)
    with open(out_rpkg, "wb") as raw_fh:
        with gzip.GzipFile(filename="", fileobj=raw_fh, mode="wb", mtime=0, compresslevel=9) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for name, payload, mode in (
                    ("manifest.json", manifest_bytes, 0o644),
                    (entry_xz_rel, xz_data, 0o755),
                ):
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(payload)
                    ti.mode = mode
                    ti.mtime = 0
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    tf.addfile(ti, io.BytesIO(payload))
    return out_rpkg


def _has_third_party_require(go_mod_path: Path) -> bool:
    """Return True if go.mod declares any require dependency entry."""
    if not go_mod_path.is_file():
        return False
    in_block = False
    for raw_line in go_mod_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_block:
            if line == ")":
                in_block = False
                continue
            return True
        if line == "require (":
            in_block = True
            continue
        if line.startswith("require ") and line != "require ()":
            return True
    return False


def generate_compact_host_module(
    compact_dir: Path,
    host_src: Path,
    plugins_dir: Path,
    specs: list[AppletSpec],
) -> None:
    """Copy host_src into compact_dir and wire selected pure-stdlib applets via registerBuiltinApplet."""
    non_stdlib = [s.name for s in specs if not s.pure_stdlib]
    if non_stdlib:
        raise ValueError(
            f"compact-host mode only supports pure-stdlib applets (rejected: {', '.join(non_stdlib)})"
        )
    if not (host_src / "go.mod").is_file():
        raise FileNotFoundError(f"missing go.mod in --compact-host-src {host_src}")
    if not (host_src / "builtin_box.go").is_file():
        raise FileNotFoundError(f"missing builtin_box.go in --compact-host-src {host_src}")

    repo_dirs: dict[str, Path] = {}
    for spec in specs:
        repo_dir = resolve_repo_dir(plugins_dir, spec)
        if _has_third_party_require(repo_dir / "go.mod"):
            raise ValueError(
                f"compact-host mode rejects applet {spec.name!r}: {repo_dir / 'go.mod'} declares third-party require dependencies"
            )
        repo_dirs[spec.name] = repo_dir

    if compact_dir.exists():
        shutil.rmtree(compact_dir)
    shutil.copytree(host_src, compact_dir, ignore=shutil.ignore_patterns(".git"))

    go_mod_text = (compact_dir / "go.mod").read_text(encoding="utf-8")
    mod_match = re.search(r"^module\s+(\S+)", go_mod_text, flags=re.M)
    module_name = mod_match.group(1) if mod_match else "zteplus"

    imports: list[str] = []
    registrations: list[str] = []
    for spec in specs:
        repo_dir = repo_dirs[spec.name]
        rewrite_main_package(repo_dir / "cmd" / spec.cmd_subdir, compact_dir / "applets" / spec.pkg, spec.pkg)
        imports.append(f'\t"{module_name}/applets/{spec.pkg}"')
        registrations.append(f"\tregisterBuiltinApplet({json.dumps(spec.name)}, {spec.pkg}.Main)")

    gen_lines = [
        "// Code generated by tools/multicall_box/build_box.py --compact-host-src; DO NOT EDIT.",
        "",
        "package main",
        "",
        "import (",
        *imports,
        ")",
        "",
        "func init() {",
        *registrations,
        "}",
        "",
    ]
    (compact_dir / "builtin_applets_gen.go").write_text("\n".join(gen_lines), encoding="utf-8")


def build_compact_host(
    compact_dir: Path,
    out_path: Path,
    arch: str,
    offline: bool = True,
) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "go", "build",
        "-trimpath", "-buildvcs=false",
        f"-ldflags={GO_LDFLAGS}",
        "-o", str(out_path),
        ".",
    ]
    run_cmd(cmd, cwd=compact_dir, env=go_build_env(arch, offline=offline))
    return out_path


def host_go_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    return m


def go_build_env(arch: str, offline: bool = True) -> dict[str, str]:
    goos = "linux" if arch != "host" else platform.system().lower()
    goarch = host_go_arch() if arch == "host" else arch
    env = {
        **os.environ,
        "CGO_ENABLED": "0",
        "GOOS": goos,
        "GOARCH": goarch,
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
    }
    if offline:
        env["GOPROXY"] = "off"
        env["GOSUMDB"] = "off"
    return env


def build_box(
    mod_dir: Path,
    specs: list[AppletSpec],
    out_path: Path,
    arch: str,
    offline: bool = True,
) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tags = ",".join(s.tag for s in specs)
    cmd = [
        "go", "build",
        "-trimpath", "-buildvcs=false",
        f"-ldflags={GO_LDFLAGS}",
        "-tags", tags,
        "-o", str(out_path),
        "./cmd/zteplus-box",
    ]
    run_cmd(cmd, cwd=mod_dir, env=go_build_env(arch, offline=offline))
    return out_path


def parse_smaps_rollup(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(Rss|Pss|Pss_Anon|Pss_File|Shared_Clean|Private_Dirty):\s+(\d+)\s+kB", line)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def wait_http_200(url: str, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return len(r.read())
        except Exception as e:
            last_err = e
            time.sleep(0.05)
    raise RuntimeError(f"GET {url} failed: {last_err}")


def run_benchmark(plugins_dir: Path, work_dir: Path) -> None:
    out_dir = work_dir / "bench-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    arm_env = go_build_env("arm64", offline=True)

    print("=== [1/3] Standalone ARM64 baselines ===")
    solo_sizes: dict[str, tuple[int, int]] = {}
    for spec in OFFICIAL_APPLETS:
        repo = resolve_repo_dir(plugins_dir, spec)
        raw_p = out_dir / f"solo-{spec.name}.arm64"
        xz_p = out_dir / f"solo-{spec.name}.arm64.xz"
        run_cmd(
            ["go", "build", "-trimpath", "-buildvcs=false", f"-ldflags={GO_LDFLAGS}", "-o", str(raw_p), f"./cmd/{spec.cmd_subdir}"],
            cwd=repo,
            env=arm_env,
        )
        xz_compress(raw_p, xz_p)
        solo_sizes[spec.name] = (raw_p.stat().st_size, xz_p.stat().st_size)
        print(f"  {spec.name:14s} raw={raw_p.stat().st_size/1048576:5.2f} MiB   xz={xz_p.stat().st_size/1048576:5.2f} MiB")

    print("\n=== [2/3] Composable ARM64 Multi-call Binary combinations ===")
    box_stdlib = work_dir / "box-stdlib"
    box_all = work_dir / "box-all"
    generate_box_module(box_stdlib, plugins_dir, parse_applets("stdlib-6"))
    generate_box_module(box_all, plugins_dir, parse_applets("all"))

    combos = [
        ("2-in-1 (ddns+home-dns)", box_stdlib, parse_applets("ddns,home-dns")),
        ("3-in-1 (net suite)", box_stdlib, parse_applets("lan-speed,net-capture,smart-qos")),
        ("5-in-1 (pure stdlib)", box_stdlib, parse_applets("stdlib-5")),
        ("6-in-1 (+tailscale-ui)", box_stdlib, parse_applets("stdlib-6")),
        ("7-in-1 (all official)", box_all, parse_applets("all")),
    ]
    for title, mod_dir, specs in combos:
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
        raw_p = out_dir / f"{slug}.arm64"
        xz_p = out_dir / f"{slug}.arm64.xz"
        build_box(mod_dir, specs, raw_p, arch="arm64", offline=True)
        xz_compress(raw_p, xz_p)
        solo_raw = sum(solo_sizes[s.name][0] for s in specs)
        solo_xz = sum(solo_sizes[s.name][1] for s in specs)
        save_xz = (1.0 - xz_p.stat().st_size / solo_xz) * 100.0
        print(
            f"  {title:24s} raw={raw_p.stat().st_size/1048576:5.2f} MiB (vs {solo_raw/1048576:5.2f})   "
            f"xz={xz_p.stat().st_size/1048576:5.2f} MiB (vs {solo_xz/1048576:5.2f}, -{save_xz:.1f}%)"
        )

    print("\n=== [3/3] 5-process Linux PSS shared-memory benchmark ===")
    if platform.system() != "Linux" or not Path("/proc/self/smaps_rollup").exists():
        print("  Skipped: /proc/<pid>/smaps_rollup is Linux-only.")
        return

    native_dir = out_dir / "native"
    native_dir.mkdir(parents=True, exist_ok=True)
    host_env = go_build_env("host", offline=True)
    five = parse_applets("stdlib-5")
    for spec in five:
        repo = resolve_repo_dir(plugins_dir, spec)
        run_cmd(
            ["go", "build", "-trimpath", "-buildvcs=false", f"-ldflags={GO_LDFLAGS}", "-o", str(native_dir / spec.name), f"./cmd/{spec.cmd_subdir}"],
            cwd=repo,
            env=host_env,
        )
    box_bin = build_box(box_stdlib, five, native_dir / "zteplus-box", arch="host", offline=True)
    sym_dir = native_dir / "symlinks"
    run_cmd([str(box_bin), "--install", str(sym_dir)])
    subprocess.run(["sync"], check=True)
    time.sleep(0.2)

    def measure(label: str, bin_dir: Path) -> None:
        tmp = Path(tempfile.mkdtemp(prefix=f"zteplus-mc-{label}-"))
        procs: list[tuple[str, subprocess.Popen[bytes], str]] = []
        try:
            cmds = [
                ("lan-speed", [str(bin_dir / "lan-speed"), "-listen", "127.0.0.1:19110", "-data-dir", str(tmp / "d1")], "http://127.0.0.1:19110/api/status"),
                ("ddns", [str(bin_dir / "ddns"), "-listen", "127.0.0.1:19112", "-data-dir", str(tmp / "d2")], "http://127.0.0.1:19112/api/status"),
                ("home-dns", [str(bin_dir / "home-dns"), "-http", "127.0.0.1:19118", "-dns", "127.0.0.1:11056", "-data-dir", str(tmp / "d3")], "http://127.0.0.1:19118/api/status"),
                ("net-capture", [str(bin_dir / "net-capture")], "http://127.0.0.1:9118/api/status"),
                ("smart-qos", [str(bin_dir / "smart-qos")], "http://127.0.0.1:9120/api/state"),
            ]
            for name, cmd, url in cmds:
                (tmp / f"da-{name}").mkdir()
                (tmp / f"rt-{name}").mkdir()
                env = {
                    **os.environ,
                    "RPKG_DATA_DIR": str(tmp / f"da-{name}"),
                    "RPKG_RUNTIME_DIR": str(tmp / f"rt-{name}"),
                    "RPKG_LAN_IP": "127.0.0.1",
                    "GOMEMLIMIT": "20MiB",
                    "GOMAXPROCS": "1",
                }
                procs.append((name, subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), url))
            for _, _, url in procs:
                wait_http_200(url)
            time.sleep(0.4)
            tot_pss = tot_file = tot_anon = tot_shared = 0
            for _, p, _ in procs:
                sm = parse_smaps_rollup(p.pid)
                tot_pss += sm.get("Pss", 0)
                tot_file += sm.get("Pss_File", 0)
                tot_anon += sm.get("Pss_Anon", 0)
                tot_shared += sm.get("Shared_Clean", 0)
            print(
                f"  {label:14s} Total PSS={tot_pss/1024:5.2f} MiB "
                f"(Pss_File={tot_file/1024:5.2f} MiB, Pss_Anon={tot_anon/1024:5.2f} MiB, Shared_Clean={tot_shared/1024:5.2f} MiB)"
            )
        finally:
            for _, p, _ in procs:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
            for _, p, _ in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            shutil.rmtree(tmp, ignore_errors=True)

    measure("standalone-5", native_dir)
    measure("multicall-5", sym_dir)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build or benchmark a composable ZTEPlus multi-call plugin binary.")
    ap.add_argument("--plugins-dir", type=Path, help="Directory holding cloned zteplus-plugin-* repositories.")
    ap.add_argument("--fetch", action="store_true", help="Shallow-clone missing official plugin repos from GitHub.")
    ap.add_argument("--org", default="MiohalationM", help="GitHub org/user used with --fetch (default: MiohalationM).")
    ap.add_argument(
        "--applets",
        default="stdlib-5",
        help="Comma-separated applet names or presets (stdlib-5, stdlib-6, all). Default: stdlib-5.",
    )
    ap.add_argument("--arch", choices=("arm64", "amd64", "host"), default="arm64", help="Target Go architecture.")
    ap.add_argument("--out", type=Path, help="Output binary path (default: <work-dir>/zteplus-box).")
    ap.add_argument("--xz", action="store_true", help="Also emit official xz -9e compressed <out>.xz.")
    ap.add_argument("--pack-rpkg", type=Path, help="Pack built zteplus-box into an RPKG v1.1 runtime package (.rpkg).")
    ap.add_argument("--version", default="2.1.0", help="Runtime package version used with --pack-rpkg (default: 2.1.0).")
    ap.add_argument(
        "--compact-host-src",
        type=Path,
        help="Copy src/zteplus into temp build dir, embed pure-stdlib applets, and build zteplus-compact.",
    )
    ap.add_argument("--emit-shims", type=Path, help="Optional directory to emit example thin-shim run.sh scripts.")
    ap.add_argument("--work-dir", type=Path, help="Keep generated Go module in this directory (default: temp dir).")
    ap.add_argument("--online-go", action="store_true", help="Allow Go module downloads (needed if wg-panel deps are not cached).")
    ap.add_argument("--benchmark", action="store_true", help="Run full ARM64 size matrix + Linux 5-process PSS benchmark.")
    args = ap.parse_args(argv)

    if args.pack_rpkg and args.compact_host_src:
        raise SystemExit("--pack-rpkg cannot be combined with --compact-host-src")

    tmp_root: Path | None = None
    try:
        work_dir = args.work_dir
        if work_dir is None:
            tmp_root = Path(tempfile.mkdtemp(prefix="zteplus-multicall-"))
            work_dir = tmp_root
        else:
            work_dir.mkdir(parents=True, exist_ok=True)

        plugins_dir = args.plugins_dir or (work_dir / "repos")
        specs = parse_applets("all" if args.benchmark else args.applets)

        if args.fetch:
            fetch_repos(plugins_dir, specs, org=args.org)

        if args.benchmark:
            run_benchmark(plugins_dir, work_dir)
            return 0

        if args.compact_host_src is not None:
            compact_dir = work_dir / "compact-host"
            generate_compact_host_module(compact_dir, args.compact_host_src, plugins_dir, specs)
            out_path = args.out or (work_dir / f"zteplus-compact-{args.arch}")
            if args.out is None and tmp_root is not None:
                raise SystemExit("specify --out <path> (or --work-dir) so the built binary is kept after exit")
            build_compact_host(compact_dir, out_path, arch=args.arch, offline=not args.online_go)
            raw_bytes = out_path.stat().st_size
            print(f"Built {out_path} ({raw_bytes:,} B / {raw_bytes/1048576:.2f} MiB) with built-in applets: {[s.name for s in specs]}")
            if args.xz:
                xz_path = Path(str(out_path) + ".xz")
                xz_compress(out_path, xz_path)
                xz_bytes = xz_path.stat().st_size
                print(f"Compressed {xz_path} ({xz_bytes:,} B / {xz_bytes/1048576:.2f} MiB)")
            if args.emit_shims:
                emit_thin_shims(args.emit_shims, specs)
                print(f"Emitted thin shim scripts under {args.emit_shims}")
            return 0

        mod_dir = work_dir / "box"
        generate_box_module(mod_dir, plugins_dir, specs)
        out_path = args.out or (work_dir / f"zteplus-box-{args.arch}")
        if args.out is None and tmp_root is not None:
            raise SystemExit("specify --out <path> (or --work-dir) so the built binary is kept after exit")

        build_box(mod_dir, specs, out_path, arch=args.arch, offline=not args.online_go)
        raw_bytes = out_path.stat().st_size
        print(f"Built {out_path} ({raw_bytes:,} B / {raw_bytes/1048576:.2f} MiB) with applets: {[s.name for s in specs]}")

        xz_path: Path | None = None
        if args.xz:
            xz_path = Path(str(out_path) + ".xz")
            xz_compress(out_path, xz_path)
            xz_bytes = xz_path.stat().st_size
            print(f"Compressed {xz_path} ({xz_bytes:,} B / {xz_bytes/1048576:.2f} MiB)")

        if args.pack_rpkg:
            pack_runtime_rpkg(out_path, args.pack_rpkg, version=args.version, arch=args.arch, xz_path=xz_path)
            rpkg_bytes = args.pack_rpkg.stat().st_size
            print(f"Packed runtime RPKG {args.pack_rpkg} ({rpkg_bytes:,} B / {rpkg_bytes/1048576:.2f} MiB)")

        if args.emit_shims:
            emit_thin_shims(args.emit_shims, specs)
            print(f"Emitted thin shim scripts under {args.emit_shims}")

        return 0
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
