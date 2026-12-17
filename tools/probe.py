"""Read-only ZTE ZXSLC web-admin probe: login, identity, optional config export.

Only performs login + information reads. Export is opt-in (--backup) and is a
download endpoint, not a restore. No configuration write path exists here.
"""
import argparse
import hashlib
import http.client
import json
import os
import secrets
import sys
from http.cookies import SimpleCookie
from urllib.parse import urlencode
import xml.etree.ElementTree as ET


class Router:
    def __init__(self, host, port=80, timeout=20):
        self.host = host
        self.port = port
        self.origin = "http://%s%s" % (host, "" if port == 80 else ":%d" % port)
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)
        self.cookies = {}
        self.token = None

    def request(self, path, form=None, body=None, content_type=None, dump=None):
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
        if dump:
            with open(dump, "wb") as fh:
                fh.write(data)
        return resp.status, dict(resp.getheaders()), data

    def login(self, password, user="admin"):
        self.request("/")
        status, _, data = self.request("/?_type=loginsceneData&_tag=login_token_json", dump="probe/login_token.bin")
        info = json.loads(data)
        self.token = info.get("_sessionToken")
        digest = hashlib.sha256((password + info.get("logintoken", "")).encode()).hexdigest()
        status, _, data = self.request(
            "/?_type=loginData&_tag=login_entry",
            form={"Username": user, "Password": digest, "action": "login",
                  "Frm_Logintoken": "", "captchaCode": ""},
            dump="probe/login_reply.json")
        try:
            reply = json.loads(data)
        except Exception:
            return {"ok": False, "raw": data[:400].decode("utf-8", "replace")}
        if reply.get("sess_token"):
            self.token = reply["sess_token"]
        return {"ok": bool(reply.get("login_need_refresh") or reply.get("sess_token")),
                "reply_keys": sorted(reply.keys()),
                "loginErrMsg": reply.get("loginErrMsg"),
                "sess_token_present": bool(reply.get("sess_token"))}

    def get(self, tag, kind="vueData", dump=None):
        return self.request("/?_type=%s&_tag=%s" % (kind, tag), dump=dump)


def xml_pairs(data):
    tree = ET.fromstring(data)
    out = {}
    for obj in tree.iter():
        if obj.tag.startswith("OBJ_") or obj.tag == "Instance":
            names = [n.text for n in obj.findall("ParaName")]
            values = [n.text for n in obj.findall("ParaValue")]
            if names and len(names) == len(values):
                out.update(dict(zip(names, values)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.5.1")
    ap.add_argument("--password", default=os.environ.get("ROUTER_PW", ""),
                    help="web admin password (or set ROUTER_PW)")
    ap.add_argument("--backup", action="store_true", help="also download config.bin (read-only)")
    ap.add_argument("--out", default="config-original.bin")
    args = ap.parse_args()
    if not args.password:
        ap.error("--password or ROUTER_PW is required")

    r = Router(args.host)
    print("[*] login:", r.login(args.password))

    for tag, kind in (("security_globalctl_data", "vueData"),
                      ("vue_nowversion_lua", "vueData"),
                      ("vueinfo_data", "hiddenData"),
                      ("vue_dev_info_data", "hiddenData")):
        try:
            status, hdrs, data = r.get(tag, kind, dump="probe/%s.bin" % tag)
            text = data.decode("utf-8", "replace")
            print("[*] %-32s http=%s len=%d" % (tag, status, len(data)))
            if text.lstrip().startswith("<"):
                fields = xml_pairs(data)
                keep = {k: v for k, v in fields.items()
                        if any(s in k.lower() for s in ("ver", "model", "title", "name", "hw", "sw", "serial", "mac"))}
                print(json.dumps(keep, ensure_ascii=False, indent=2)[:1500])
            else:
                print(text[:400])
        except Exception as exc:
            print("[!] %s failed: %s" % (tag, exc))

    if not args.backup:
        print("[*] backup not requested (--backup to enable)")
        return 0

    # prepare export using the tag documented by the SR7420 project, tolerate failure
    for tag in ("vue_loadprevent_data", "vue_cloudupload_data", "vue_dereset_data"):
        try:
            status, _, data = r.request("/?_type=vueData&_tag=%s" % tag,
                                        form={"sessToken": r.token}, dump="probe/prep_%s.bin" % tag)
            txt = data.decode("utf-8", "replace")
            print("[*] prepare %-26s http=%s errstr=%s" % (tag, status, "SUCC" in txt))
        except Exception as exc:
            print("[!] prepare %s: %s" % (tag, exc))

    boundary = "----zteprobe" + secrets.token_hex(8)
    body = ("--%s\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n\r\n--%s--\r\n"
            % (boundary, boundary)).encode()
    status, hdrs, data = r.request("/?_type=vueData&_tag=do_download_usercfg", body=body,
                                   content_type="multipart/form-data; boundary=" + boundary)
    print("[*] download http=%s len=%d ctype=%s" % (status, len(data), hdrs.get("Content-Type")))
    if data[:4] == b"\x01\x02\x03\x04" or b"ZTE" in data[:64]:
        with open(args.out, "wb") as fh:
            fh.write(data)
        print("[+] saved", args.out)
    else:
        print("[!] unexpected payload head:", data[:64].hex())
        with open("probe/download_unexpected.bin", "wb") as fh:
            fh.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
