"""Run an arbitrary read-mostly command list on the router shell over Telnet.

Usage:  python zsh_run.py --password PW --cmd "id" --cmd "df -k" ...
        python zsh_run.py --password PW --file commands.txt
"""
import argparse
import re
import socket
import sys
import time

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
PROMPT = re.compile(rb"(?:^|\n)[^\n]{0,60}[#>] ?$")


def strip_telnet(data):
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] != IAC:
            out.append(data[i])
            i += 1
            continue
        if i + 1 >= len(data):
            break
        cmd = data[i + 1]
        if cmd in (DO, DONT, WILL, WONT):
            i += 3
        elif cmd == SB:
            j = data.find(bytes([IAC, SE]), i + 2)
            i = j + 2 if j != -1 else len(data)
        else:
            i += 2
    return bytes(out)


class Shell:
    def __init__(self, host="192.168.5.1", port=23, user="root", password="", timeout=8):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(1.0)
        self.buf = bytearray()
        self._read(lambda b: b"Login:" in b or b"login:" in b, 6)
        self._send(user)
        self._read(lambda b: b"Password:" in b or b"password:" in b, 6)
        self._send(password)
        self._read(lambda b: PROMPT.search(b) is not None, 8)

    def _send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _read(self, predicate, deadline):
        end = time.time() + deadline
        while time.time() < end:
            try:
                chunk = self.sock.recv(8192)
            except socket.timeout:
                if predicate(bytes(self.buf)):
                    break
                continue
            if not chunk:
                break
            self.buf += strip_telnet(chunk)
            if predicate(bytes(self.buf)):
                break
        data = bytes(self.buf)
        self.buf.clear()
        return data

    def run(self, cmd, deadline=12):
        self._send(cmd)
        out = self._read(lambda b: PROMPT.search(b) is not None, deadline)
        text = out.decode("utf-8", "replace")
        if text.startswith(cmd):
            text = text[len(cmd):]
        return text.strip("\r\n")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.5.1")
    ap.add_argument("--password", required=True)
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--file")
    args = ap.parse_args()

    cmds = list(args.cmd)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            cmds += [l.strip() for l in fh if l.strip() and not l.startswith("#")]

    sh = Shell(args.host, password=args.password)
    for cmd in cmds:
        print("\n### %s" % cmd)
        print(sh.run(cmd))
    sh.close()


if __name__ == "__main__":
    main()
