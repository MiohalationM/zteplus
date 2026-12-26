package workflow

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

var sr7011BannedAppletREs = []*regexp.Regexp{
	regexp.MustCompile(`(^|[\s;&|("'])head([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])tail([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])base64([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])sha256sum([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])stat([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])mktemp([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])setsid([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])nohup([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])timeout([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])readlink([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])realpath([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])pkill([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])pgrep([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])sort([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])nc([\s;&|)"']|$)`),
	regexp.MustCompile(`grep(\s+-[A-Za-z]+)*\s+-[A-Za-z]*x[A-Za-z]*([\s;&|)"']|$)`),
}

func assertNoSR7011BannedApplets(t *testing.T, label, script string) {
	t.Helper()
	// Strip pure comment lines before checking command invocations.
	var codeLines []string
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		// Allow explicit read-only feature detection `command -v sha256sum`.
		cleaned := strings.ReplaceAll(line, "command -v sha256sum", "")
		codeLines = append(codeLines, cleaned)
	}
	code := strings.Join(codeLines, "\n")
	if strings.Contains(code, "/lxc/lxclower/bin/busybox") {
		t.Errorf("%s references BE5100 BusyBox path /lxc/lxclower/bin/busybox", label)
	}
	for _, re := range sr7011BannedAppletREs {
		if loc := re.FindString(code); loc != "" {
			t.Errorf("%s uses BusyBox v1.17.2 banned applet %q in:\n%s", label, strings.TrimSpace(loc), code)
		}
	}
}

func assertPOSIXShellSyntax(t *testing.T, label, script string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s failed /bin/sh -n: %v\noutput: %s\nscript:\n%s", label, err, string(out), script)
	}
}

func TestSR7011EmbeddedDropbearARM64Asset(t *testing.T) {
	xz, err := EmbeddedDropbearARM64XZ()
	if err != nil {
		t.Fatalf("EmbeddedDropbearARM64XZ: %v", err)
	}
	if len(xz) < 12 || xz[0] != 0xfd || xz[1] != 0x37 || xz[2] != 0x7a || xz[3] != 0x58 || xz[4] != 0x5a || xz[5] != 0x00 || xz[7] != 0x01 {
		t.Fatalf("unexpected XZ header: %x", xz[:min(12, len(xz))])
	}
	if got := AssetDigest(xz); got != dropbearARM64XZSHA256 {
		t.Fatalf("dropbear-arm64.xz digest = %s, want %s", got, dropbearARM64XZSHA256)
	}
	// Mutating returned slice must not corrupt embedded copy.
	xz[0] ^= 0xff
	xz2, err := EmbeddedDropbearARM64XZ()
	if err != nil || xz2[0] != 0xfd {
		t.Fatalf("EmbeddedDropbearARM64XZ returned aliased slice: err=%v byte0=%x", err, xz2[0])
	}
	// Optionally verify decompressed ELF64 LE AArch64 header when local xz exists.
	if xzBin, lookErr := exec.LookPath("xz"); lookErr == nil {
		cmd := exec.Command(xzBin, "-dc")
		cmd.Stdin = bytes.NewReader(xz2)
		raw, runErr := cmd.Output()
		if runErr != nil {
			t.Fatalf("xz -dc dropbear-arm64.xz: %v", runErr)
		}
		if len(raw) < 20 {
			t.Fatalf("decompressed dropbear-arm64 too short: %d", len(raw))
		}
		hdr := hex.EncodeToString(raw[:20])
		if !strings.HasPrefix(hdr, "7f454c460201") || hdr[36:40] != "b700" {
			t.Fatalf("decompressed dropbear-arm64 is not ELF64 LE AArch64: hdr=%s", hdr)
		}
	}
}

func TestSR7011ScriptsPOSIXSyntaxAndAppletBans(t *testing.T) {
	sr, ok := ztecfg.ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile missing")
	}
	be, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("be5100 profile missing")
	}

	scripts := map[string]string{
		"qduuHookScript":                 qduuHookScript,
		"qduuChainHookScript":            qduuChainHookScript,
		"ssh32StartScriptARM64":          ssh32StartScriptARM64,
		"ssh32StopScriptARM64":           ssh32StopScriptARM64,
		"startWrapperForProfile(sr7011)": string(startWrapperForProfile(sr)),
		"stopWrapperForProfile(sr7011)":  string(stopWrapperForProfile(sr)),
		"stopZTEPlusProcessCmd":          stopZTEPlusProcessCmd(sr),
		"stopDropbearSync":               stopDropbearCmdForProfile(sr, false),
		"stopDropbearDetached":           stopDropbearCmdForProfile(sr, true),
		"stopTelnetdSync":                stopTelnetdCmdForProfile(sr, false),
		"stopTelnetdDetached":            stopTelnetdCmdForProfile(sr, true),
		"startZTEPlusDetached":           startZTEPlusDetachedCmd(sr),
		"rebootCmd":                      rebootCmdForProfile(sr),
		"sideStoreCleanup":               sideStoreCleanupCommandForProfile(sr),
		"residueCheck":                   residueCheckCommandForProfile(sr),
	}
	for name, body := range scripts {
		assertPOSIXShellSyntax(t, name, body)
		assertNoSR7011BannedApplets(t, name, body)
	}
	if !strings.Contains(qduuHookScript, QDUUHookVersion) || !strings.Contains(qduuHookScript, QDUUHookMarker) {
		t.Fatal("qduuHookScript missing ownership marker")
	}
	if !strings.Contains(qduuChainHookScript, QDUUHookChainVersion) || !strings.Contains(qduuChainHookScript, QDUUHookMarker) {
		t.Fatal("qduuChainHookScript missing V2 ownership marker")
	}
	if !strings.Contains(qduuChainHookScript, `/Plugin/uuplugin.zteplus-stock "$@"`) {
		t.Fatal("qduuChainHookScript must chain-load /Plugin/uuplugin.zteplus-stock with \"$@\"")
	}
	if strings.Contains(ssh32StartScriptARM64, "ld-linux.so.3") {
		t.Fatal("ssh32StartScriptARM64 must invoke static dropbear directly without ld-linux.so.3")
	}
	if QDUUConfContent != "version=v99.0.0\n" {
		t.Fatalf("QDUUConfContent = %q, want version=v99.0.0\\n", QDUUConfContent)
	}

	// BE5100 baseline helper outputs remain 100% unchanged.
	if !bytes.Equal(startWrapperForProfile(be), startWrapper("zteplus")) {
		t.Fatal("be5100 startWrapper changed")
	}
	if !bytes.Equal(stopWrapperForProfile(be), stopWrapper("zteplus")) {
		t.Fatal("be5100 stopWrapper changed")
	}
	if stopDropbearCmdForProfile(be, true) != stopDropbearCmd(true) {
		t.Fatal("be5100 stopDropbearCmd changed")
	}
	if stopTelnetdCmdForProfile(be, true) != stopTelnetdCmd(true) {
		t.Fatal("be5100 stopTelnetdCmd changed")
	}
	if sideStoreCleanupCommandForProfile(be) != sideStoreCleanupCommand() {
		t.Fatal("be5100 sideStoreCleanupCommand changed")
	}
	if residueCheckCommandForProfile(be) != residueCheckCommand() {
		t.Fatal("be5100 residueCheckCommand changed")
	}
}

func syntheticSR7011ConfigBlob(t *testing.T, qduuVal string) []byte {
	t.Helper()
	sr, ok := ztecfg.ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile missing")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
<Row No="0">
<DM name="ModelName" val="BE3600 Pro"/>
<DM name="HostName" val="ZXSLC SR7011-000000"/>
</Row>
</Tbl>
<Tbl name="QDCfg" RowCount="1">
<Row No="0">
<DM name="QdUUplugindEnable" val="` + qduuVal + `"/>
</Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
<Row No="0">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="Wan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val=""/>
</Row>
</Tbl>
<Tbl name="CloudServer" RowCount="1">
<Row No="0">
<DM name="AutoUpgrade" val="1"/>
<DM name="ScheduledUpgrade" val="1"/>
</Row>
</Tbl>
<Tbl name="TimeUpgrade" RowCount="1">
<Row No="0">
<DM name="TimerSwitch" val="1"/>
</Row>
</Tbl>
<Tbl name="Upgrade" RowCount="1">
<Row No="0">
<DM name="UpgradeUserCfgEn" val="1"/>
</Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, sr.Keys[0], sr.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic SR7011 config: %v", err)
	}
	return blob
}

// sr7011FakeShell models BusyBox v1.17.2 on ZXSLC SR7011: NO PluginInfo table,
// NO sha256sum, NO base64, NO /lxc/lxclower/bin/busybox, with /Plugin/ybb
// pre-populated and QDCfg.QdUUplugindEnable controlling autostart.
type sr7011FakeShell struct {
	mu               sync.Mutex
	files            map[string][]byte
	dirs             map[string]bool
	cmds             []string
	qduuEnable       string
	switches         map[string]string
	telnet           map[string]string
	pluginFreeBytes  int64
	decompressedSize map[string]int64
	elfHeaderHex     string
	pluginInfoCalls  int
	ybbTouched       bool
	qduuSetAtSSH     string
	sshVerified      bool
	mounts           string
	noSHA256         bool
	noMD5            bool
	hasDropbearKey   string
	multiAPMode      string
	wancXML          string
	blockDownload    bool
	blockUpload      bool
	failUploadPath   string
	failQDUUSet      bool
	uploadBytesCalls int
	downloadCalls    int
	lnCalls          int
}

func newSR7011FakeShell() *sr7011FakeShell {
	return &sr7011FakeShell{
		files: map[string][]byte{
			"/Plugin/ybb/2882303761520109496/ybbplugin": []byte("stock-ybb"),
		},
		dirs: map[string]bool{
			"/Plugin":     true,
			"/Plugin/ybb": true,
		},
		qduuEnable: "0",
		switches: map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "1",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		},
		telnet: map[string]string{
			"TS_Enable":  "1",
			"Lan_Enable": "1",
			"Wan_Enable": "0",
		},
		pluginFreeBytes:  26560 * 1024, // 25.94 MiB free (real SR7011 telemetry)
		decompressedSize: map[string]int64{},
		elfHeaderHex:     "7f454c460201010000000000000000000200b700",
		noSHA256:         true,
		noMD5:            true, // real SR7011 BusyBox v1.17.2 omits BOTH sha256sum and md5sum
	}
}

func (s *sr7011FakeShell) User() string { return "Z500_w9bZ" }
func (s *sr7011FakeShell) Close() error { return nil }

func (s *sr7011FakeShell) UploadBytes(_ context.Context, remotePath string, data []byte, _ uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploadBytesCalls++
	if s.blockUpload {
		return errors.New("base64 unavailable on telnet transport")
	}
	if s.failUploadPath != "" && remotePath == s.failUploadPath {
		return errors.New("injected upload failure for " + remotePath)
	}
	if strings.HasPrefix(remotePath, "/Plugin/ybb") {
		s.ybbTouched = true
		return errors.New("must not touch /Plugin/ybb")
	}
	s.dirs[path.Dir(remotePath)] = true
	s.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (s *sr7011FakeShell) DownloadBytes(_ context.Context, remotePath string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.downloadCalls++
	if s.blockDownload {
		return nil, errors.New("base64 unavailable on telnet transport")
	}
	data, ok := s.files[remotePath]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (s *sr7011FakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)
	if cmd == postRebootFlashReadyCmd {
		return "/Plugin rw\nREADY\n", "", 0, nil
	}

	if strings.Contains(cmd, "PluginInfo") {
		s.pluginInfoCalls++
		return "", "table PluginInfo not found", 1, nil
	}
	if strings.Contains(cmd, "/Plugin/ybb") && (strings.Contains(cmd, "rm ") || strings.Contains(cmd, "mv ") || strings.Contains(cmd, "cp ")) {
		s.ybbTouched = true
		return "", "forbidden ybb mutation", 1, nil
	}

	switch {
	case strings.Contains(cmd, " --sha256 "):
		p := ""
		if idx := strings.Index(cmd, " --sha256 "); idx >= 0 {
			p = firstSingleQuoted(cmd[idx+len(" --sha256 "):])
		}
		if d, ok := s.files[p]; ok {
			return fmt.Sprintf("%s  %s\n", AssetDigest(d), filepath.Base(p)), "", 0, nil
		}
		return "", "no such file", 1, nil
	case cmd == "command -v md5sum >/dev/null 2>&1":
		if s.noMD5 {
			return "", "", 1, nil
		}
		return "/usr/bin/md5sum\n", "", 0, nil
	case strings.HasPrefix(cmd, "md5sum "):
		if s.noMD5 {
			return "", "md5sum: not found", 127, nil
		}
		p := firstSingleQuoted(cmd)
		if d, ok := s.files[p]; ok {
			return fmt.Sprintf("%s  %s\n", liteMD5Hex(d), p), "", 0, nil
		}
		return "", "no such file", 1, nil
	case strings.HasPrefix(cmd, "wc -c < "):
		p := firstSingleQuoted(cmd)
		if d, ok := s.files[p]; ok {
			return strconv.Itoa(len(d)) + "\n", "", 0, nil
		}
		return "", "no such file", 1, nil
	case strings.HasPrefix(cmd, "xzcat ") && strings.HasSuffix(cmd, ">/dev/null"):
		p := firstSingleQuoted(cmd)
		if d, ok := s.files[p]; ok && isValidXZ(d) {
			return "", "", 0, nil
		}
		return "", "corrupt xz", 1, nil
	case strings.HasPrefix(cmd, "hexdump -n ") && strings.Contains(cmd, "-v -e"):
		re := regexp.MustCompile(`hexdump -n (\d+)`)
		n := 64
		if m := re.FindStringSubmatch(cmd); m != nil {
			if parsed, err := strconv.Atoi(m[1]); err == nil && parsed > 0 {
				n = parsed
			}
		}
		p := lastSingleQuoted(cmd)
		data, ok := s.files[p]
		if !ok {
			return "", "no such file", 1, nil
		}
		if len(data) > n {
			data = data[:n]
		}
		return hex.EncodeToString(data) + "\n", "", 0, nil
	case cmd == "command -v sha256sum >/dev/null 2>&1":
		if s.noSHA256 {
			return "", "", 1, nil
		}
		return "/usr/bin/sha256sum\n", "", 0, nil
	case cmd == "command -v base64 >/dev/null 2>&1 && echo yes || echo no":
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.2B4.8000\n", "", 0, nil
	case strings.Contains(cmd, "boardtype"):
		return "type       : SR7011\n", "", 0, nil
	case strings.Contains(cmd, "/sys/class/mtd/mtd*/bad_blocks"):
		return "0 11\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k "):
		freeKiB := s.pluginFreeBytes / 1024
		return fmt.Sprintf("Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/mtdblock10 30720 %d %d 14%% /Plugin\n", 30720-freeKiB, freeKiB), "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p QDCfg"):
		return fmt.Sprintf("<Tbl name=\"QDCfg\" RowCount=\"1\"><Row No=\"0\"><DM name=\"QdUUplugindEnable\" val=\"%s\"/></Row></Tbl>\n", s.qduuEnable), "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB set QDCfg 0 QdUUplugindEnable "):
		if s.failQDUUSet {
			return "", "injected QDCfg set failure", 1, nil
		}
		rest := strings.TrimPrefix(cmd, "sendcmd 1 DB set QDCfg 0 QdUUplugindEnable ")
		val := strings.Fields(rest)[0]
		if val == "1" && !s.sshVerified && s.qduuSetAtSSH == "" {
			s.qduuSetAtSSH = "before-ssh-verify"
		} else if val == "1" && s.sshVerified && s.qduuSetAtSSH == "" {
			s.qduuSetAtSSH = "after-ssh-verify"
		}
		s.qduuEnable = val
		return "", "", 0, nil
	case isSwitchRead(cmd):
		return fakeSwitchTable(cmd, s.switches), "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB set "):
		fields := strings.Fields(cmd)
		if len(fields) >= 8 {
			tbl, fld, val := fields[4], fields[6], fields[7]
			if tbl == "TelnetCfg" {
				s.telnet[fld] = val
			} else if _, ok := s.switches[tbl+"."+fld]; ok {
				s.switches[tbl+"."+fld] = val
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p TelnetCfg"):
		return fmt.Sprintf("<Tbl name=\"TelnetCfg\"><Row No=\"0\"><DM name=\"TS_Enable\" val=\"%s\"/><DM name=\"Lan_Enable\" val=\"%s\"/><DM name=\"Wan_Enable\" val=\"%s\"/></Row></Tbl>\n",
			s.telnet["TS_Enable"], s.telnet["Lan_Enable"], s.telnet["Wan_Enable"]), "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PortControl"):
		return "<Tbl name=\"PortControl\"><Row No=\"0\"><DM name=\"ServName\" val=\"TELNET\"/><DM name=\"ServIPMode\" val=\"1\"/></Row></Tbl>\n", "", 0, nil
	case strings.Contains(cmd, "echo zteplus; else echo foreign"):
		if s.dirs[QDUUPluginPath] {
			return "dir\n", "", 0, nil
		}
		data, exists := s.files[QDUUPluginPath]
		if !exists {
			return "absent\n", "", 0, nil
		}
		if strings.Contains(cmd, "echo zteplus_v2") && strings.Contains(string(data), QDUUHookChainVersion) {
			return "zteplus_v2\n", "", 0, nil
		}
		if strings.Contains(string(data), QDUUHookMarker) {
			return "zteplus\n", "", 0, nil
		}
		return "foreign\n", "", 0, nil
	case strings.Contains(cmd, qduuStageHookPath) || strings.Contains(cmd, qduuStageConfPath):
		// Emulate staging (&&-joined rm -f / cp -f) and rollback ("; fi; "-separated if blocks + final rm -f).
		var stmts []string
		if strings.Contains(cmd, "; fi; ") {
			for _, seg := range strings.Split(cmd, "; fi; ") {
				seg = strings.TrimSpace(seg)
				if strings.HasPrefix(seg, "if ") && !strings.HasSuffix(seg, "; fi") {
					seg += "; fi"
				}
				stmts = append(stmts, seg)
			}
		} else {
			stmts = strings.Split(cmd, "&&")
		}
		for _, part := range stmts {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "if [ -e '") && strings.Contains(part, "mv -f '") {
				re := regexp.MustCompile(`if \[ -e '([^']+)' \] && \[ ! -e '([^']+)' \]; then mv -f '([^']+)' '([^']+)'`)
				if m := re.FindStringSubmatch(part); m != nil {
					if d, ok := s.files[m[1]]; ok {
						if _, dstExists := s.files[m[2]]; !dstExists {
							s.files[m[4]] = append([]byte(nil), d...)
							delete(s.files, m[3])
							s.dirs[path.Dir(m[4])] = true
						}
					}
				}
			} else if strings.HasPrefix(part, "if [ -e '") && strings.Contains(part, "cp -f '") {
				re := regexp.MustCompile(`if \[ -e '([^']+)' \]; then cp -f '([^']+)' '([^']+)'`)
				if m := re.FindStringSubmatch(part); m != nil {
					if d, ok := s.files[m[1]]; ok {
						s.files[m[3]] = append([]byte(nil), d...)
						s.dirs[path.Dir(m[3])] = true
					}
				}
			} else if strings.HasPrefix(part, "cp -f '") {
				re := regexp.MustCompile(`cp -f '([^']+)' '([^']+)'`)
				if m := re.FindStringSubmatch(part); m != nil {
					if d, ok := s.files[m[1]]; ok {
						s.files[m[2]] = append([]byte(nil), d...)
						s.dirs[path.Dir(m[2])] = true
					} else {
						return "", "No such file", 1, nil
					}
				}
			} else if strings.HasPrefix(part, "rm -rf ") || strings.HasPrefix(part, "rm -f ") {
				for _, tok := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(part, -1) {
					delete(s.files, tok[1])
				}
				for _, tok := range strings.Fields(part) {
					if strings.HasPrefix(tok, "/Plugin/") {
						prefix := strings.TrimSuffix(tok, "/")
						for k := range s.files {
							if k == prefix || strings.HasPrefix(k, prefix+"/") {
								delete(s.files, k)
							}
						}
						delete(s.dirs, prefix)
					}
				}
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -e '") && strings.Contains(cmd, "then mv -f '"):
		re := regexp.MustCompile(`if \[ -e '([^']+)' \]; then mv -f '([^']+)' '([^']+)'`)
		if m := re.FindStringSubmatch(cmd); m != nil {
			if d, ok := s.files[m[1]]; ok {
				s.files[m[3]] = append([]byte(nil), d...)
				delete(s.files, m[2])
				s.dirs[path.Dir(m[3])] = true
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "mv ") && strings.Contains(cmd, "' '") && !strings.HasPrefix(cmd, "mv -f "):
		mvRe := regexp.MustCompile(`mv '([^']+)' '([^']+)'`)
		if m := mvRe.FindStringSubmatch(cmd); m != nil {
			if d, ok := s.files[m[1]]; ok {
				s.files[m[2]] = append([]byte(nil), d...)
				delete(s.files, m[1])
				s.dirs[path.Dir(m[2])] = true
			} else {
				return "", "No such file", 1, nil
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "then echo exists; elif [ -e "):
		p := firstSingleQuoted(cmd)
		if d, ok := s.files[p]; ok {
			if len(d) > 0 {
				return "exists\n", "", 0, nil
			}
			return "empty\n", "", 0, nil
		}
		return "absent\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -d "):
		parts := strings.Fields(cmd)
		dir := parts[2]
		if s.dirs[dir] {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -e "):
		parts := strings.Fields(cmd)
		target := parts[2]
		if s.dirs[target] {
			return "yes\n", "", 0, nil
		}
		if _, ok := s.files[target]; ok {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -x "):
		parts := strings.Fields(cmd)
		target := strings.Trim(parts[2], "'")
		if _, ok := s.files[target]; ok {
			if strings.Contains(cmd, "echo direct") {
				return "direct\n", "", 0, nil
			}
			return "ready\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -f "):
		p := firstSingleQuoted(cmd)
		if p == "" {
			parts := strings.Fields(cmd)
			if len(parts) >= 3 {
				p = parts[2]
			}
		}
		if _, ok := s.files[p]; ok {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "mkdir -p "):
		for _, raw := range strings.Fields(strings.TrimPrefix(cmd, "mkdir -p ")) {
			d := strings.Trim(raw, "'")
			s.dirs[d] = true
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "md5sum "):
		p := firstSingleQuoted(cmd)
		data, ok := s.files[p]
		if !ok {
			return "", "No such file", 1, nil
		}
		return liteMD5Hex(data) + "  " + p + "\n", "", 0, nil
	case strings.HasPrefix(cmd, "wc -c < "):
		p := firstSingleQuoted(cmd)
		if d, ok := s.files[p]; ok {
			return strconv.Itoa(len(d)) + "\n", "", 0, nil
		}
		return "0\n", "", 0, nil
	case strings.HasPrefix(cmd, "xzcat ") && strings.Contains(cmd, "| wc -c"):
		p := firstSingleQuoted(cmd)
		if sz, ok := s.decompressedSize[p]; ok {
			return strconv.FormatInt(sz, 10) + "\n", "", 0, nil
		}
		if d, ok := s.files[p]; ok {
			return strconv.Itoa(len(d)*3) + "\n", "", 0, nil
		}
		return "", "missing xz", 1, nil
	case strings.HasPrefix(cmd, "xzcat ") && strings.Contains(cmd, " > "):
		parts := strings.Split(cmd, " > ")
		src := firstSingleQuoted(parts[0])
		dst := firstSingleQuoted(parts[1])
		if _, ok := s.files[src]; !ok {
			return "", "missing xz", 1, nil
		}
		// Materialize a synthetic ELF64 LE AArch64 payload.
		raw := make([]byte, 64)
		hdrBytes, _ := hex.DecodeString(s.elfHeaderHex)
		copy(raw, hdrBytes)
		s.dirs[path.Dir(dst)] = true
		s.files[dst] = raw
		return "", "", 0, nil
	case strings.HasPrefix(cmd, ": > "):
		p := firstSingleQuoted(cmd)
		if s.failUploadPath != "" && (p == s.failUploadPath || p == s.failUploadPath+".tmp") {
			return "", "injected write failure for " + p, 1, nil
		}
		s.dirs[path.Dir(p)] = true
		s.files[p] = nil
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "printf '") && strings.Contains(cmd, "' >> '"):
		rest := strings.TrimPrefix(cmd, "printf '")
		idx := strings.Index(rest, "' >> '")
		if idx < 0 {
			return "", "bad printf", 1, nil
		}
		fmtStr := rest[:idx]
		dst := strings.TrimSuffix(rest[idx+len("' >> '"):], "'")
		if s.failUploadPath != "" && (dst == s.failUploadPath || dst == s.failUploadPath+".tmp") {
			return "", "injected write failure for " + dst, 1, nil
		}
		decoded := decodePrintfOctal(fmtStr)
		s.dirs[path.Dir(dst)] = true
		s.files[dst] = append(s.files[dst], decoded...)
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "hexdump -n 20"):
		return s.elfHeaderHex + "\n", "", 0, nil
	case strings.Contains(cmd, "hexdump -v -e"):
		p := lastSingleQuoted(cmd)
		data, ok := s.files[p]
		if !ok {
			return "", "no such file", 1, nil
		}
		return hex.EncodeToString(data) + "\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ ! -e ") && strings.Contains(cmd, "__ZTEPLUS_ENOENT__"):
		p := firstSingleQuoted(cmd)
		if _, ok := s.files[p]; !ok {
			return "__ZTEPLUS_ENOENT__\n", "", 0, nil
		}
		return "__ZTEPLUS_OK__\n", "", 0, nil
	case strings.HasPrefix(cmd, "mv -f ") && strings.Contains(cmd, "' '"):
		for _, part := range strings.Split(cmd, "&&") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "mv -f ") {
				re := regexp.MustCompile(`mv -f '([^']+)' '([^']+)'`)
				if m := re.FindStringSubmatch(part); m != nil {
					if d, ok := s.files[m[1]]; ok {
						s.files[m[2]] = append([]byte(nil), d...)
						delete(s.files, m[1])
						s.dirs[path.Dir(m[2])] = true
					} else {
						return "", "No such file", 1, nil
					}
				}
			} else if strings.HasPrefix(part, "rm -f ") {
				for _, tok := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(part, -1) {
					delete(s.files, tok[1])
				}
			}
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "mv -f ") && strings.Contains(cmd, ".new"):
		re := regexp.MustCompile(`mv -f '([^']+)' '([^']+)'`)
		if m := re.FindStringSubmatch(cmd); m != nil {
			s.files[m[2]] = s.files[m[1]]
			delete(s.files, m[1])
			s.dirs[path.Dir(m[2])] = true
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "chmod ") && strings.Contains(cmd, "mv -f "):
		re := regexp.MustCompile(`mv -f '([^']+)' '([^']+)'`)
		if m := re.FindStringSubmatch(cmd); m != nil {
			s.files[m[2]] = s.files[m[1]]
			delete(s.files, m[1])
			s.dirs[path.Dir(m[2])] = true
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p MultiAPCfg"):
		if s.multiAPMode != "" {
			en := "1"
			if s.multiAPMode == "2" {
				en = "0"
			}
			return fmt.Sprintf("<Tbl name=\"MultiAPCfg\"><Row No=\"0\"><DM name=\"Mode\" val=\"%s\"/><DM name=\"Enable\" val=\"%s\"/></Row></Tbl>\n", s.multiAPMode, en), "", 0, nil
		}
		return "", "", 1, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p WANCIP"):
		if s.wancXML != "" {
			return s.wancXML, "", 0, nil
		}
		return "<Tbl name=\"WANCIP\" RowCount=\"1\"><Row No=\"0\"><DM name=\"WANCName\" val=\"DHCP\"/><DM name=\"ConnType\" val=\"1\"/></Row></Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p WANCPPP"):
		return "<Tbl name=\"WANCPPP\" RowCount=\"0\"></Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p WANC"):
		if s.wancXML != "" {
			return s.wancXML, "", 0, nil
		}
		return "", "", 1, nil
	case strings.HasPrefix(cmd, "p='") && strings.Contains(cmd, "ln -f "):
		// Support backupDirectELFPair hard-link snapshots and install.go rollback/upload backups.
		reVars := regexp.MustCompile(`(?:p|s|m|bp|bs|bm)='([^']*)'`)
		matches := reVars.FindAllStringSubmatch(cmd, -1)
		if len(matches) >= 6 && strings.Contains(cmd, `echo "$ep $es $em"`) {
			p, sPath, mPath := matches[0][1], matches[1][1], matches[2][1]
			bp, bs, bm := matches[3][1], matches[4][1], matches[5][1]
			ep, es, em := 0, 0, 0
			if d, ok := s.files[p]; ok {
				ep = 1
				s.files[bp] = append([]byte(nil), d...)
				s.lnCalls++
			}
			if d, ok := s.files[sPath]; ok {
				es = 1
				s.files[bs] = append([]byte(nil), d...)
				s.lnCalls++
			}
			if d, ok := s.files[mPath]; ok {
				em = 1
				s.files[bm] = append([]byte(nil), d...)
				s.lnCalls++
			}
			return fmt.Sprintf("%d %d %d\n", ep, es, em), "", 0, nil
		}
		p := firstSingleQuoted(cmd)
		if _, ok := s.files[p]; ok {
			return "existed\n", "", 0, nil
		}
		return "new\n", "", 0, nil
	case strings.HasPrefix(cmd, "p='") && strings.Contains(cmd, "mv -f \"$bx\" \"$p\""):
		// Support rollbackSwappedBinaries for both 2-file and 3-file (.md5) tuples.
		vars := map[string]string{}
		for _, m := range regexp.MustCompile(`(p|s|m|bx|bs|bm)='([^']*)'`).FindAllStringSubmatch(cmd, -1) {
			vars[m[1]] = m[2]
		}
		restoreOne := func(dst, bak string, existed bool) {
			if dst == "" {
				return
			}
			if d, ok := s.files[bak]; ok {
				s.files[dst] = append([]byte(nil), d...)
			} else if !existed {
				delete(s.files, dst)
			}
			delete(s.files, bak)
		}
		exP := strings.Contains(cmd, `if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; fi;`)
		exS := strings.Contains(cmd, `if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; fi;`)
		exM := strings.Contains(cmd, `if [ -f "$bm" ]; then mv -f "$bm" "$m" 2>/dev/null || true; fi;`)
		restoreOne(vars["p"], vars["bx"], exP)
		restoreOne(vars["s"], vars["bs"], exS)
		restoreOne(vars["m"], vars["bm"], exM)
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "p='") && strings.Contains(cmd, "echo existed; else echo new"):
		p := firstSingleQuoted(cmd)
		if _, ok := s.files[p]; ok {
			return "existed\n", "", 0, nil
		}
		return "new\n", "", 0, nil
	case strings.HasPrefix(cmd, "rm -f "):
		for _, part := range strings.Split(cmd, "&&") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "rm -f ") {
				for _, tok := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(part, -1) {
					delete(s.files, tok[1])
				}
			} else if strings.HasPrefix(part, "mv -f ") {
				re := regexp.MustCompile(`mv -f '([^']+)' '([^']+)'`)
				if m := re.FindStringSubmatch(part); m != nil {
					if d, ok := s.files[m[1]]; ok {
						s.files[m[2]] = append([]byte(nil), d...)
						delete(s.files, m[1])
						s.dirs[path.Dir(m[2])] = true
					} else {
						return "", "No such file", 1, nil
					}
				}
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "rm -rf "):
		rest := strings.TrimPrefix(cmd, "rm -rf ")
		rest = strings.Split(rest, "&&")[0]
		for _, raw := range strings.Fields(rest) {
			target := strings.Trim(raw, "'")
			if target == "" {
				continue
			}
			delete(s.dirs, target)
			for d := range s.dirs {
				if strings.HasPrefix(d, target+"/") {
					delete(s.dirs, d)
				}
			}
			for f := range s.files {
				if f == target || strings.HasPrefix(f, target+"/") {
					delete(s.files, f)
				}
			}
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "iptables=ERR"):
		pkg := 0
		if s.dirs[PkgDir] {
			pkg = 1
		}
		app := 0
		if s.dirs[AppDir] {
			app = 1
		}
		mnt := 0
		if strings.Contains(s.mounts, " /var/run/zteplus ") {
			mnt = 1
		}
		return fmt.Sprintf("iptables=0\nip6tables=0\npkg=%d\napp=%d\nmount=%d\n", pkg, app, mnt), "", 0, nil
	case strings.Contains(cmd, "dropbearkey -y"):
		if s.hasDropbearKey != "" {
			return s.hasDropbearKey + "\n", "", 0, nil
		}
		return "", "", 1, nil
	case strings.Contains(cmd, "ps 2>/dev/null | grep"):
		return "1082 Z500_w9b 17576 2852 S uuplugind\n2135 Z500_w9b 792 384 S dropbear\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func firstSingleQuoted(s string) string {
	idx := strings.IndexByte(s, '\'')
	if idx < 0 {
		return ""
	}
	rest := s[idx+1:]
	end := strings.IndexByte(rest, '\'')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func lastSingleQuoted(s string) string {
	end := strings.LastIndexByte(s, '\'')
	if end <= 0 {
		return ""
	}
	start := strings.LastIndexByte(s[:end], '\'')
	if start < 0 {
		return ""
	}
	return s[start+1 : end]
}

func decodePrintfOctal(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) && s[i+1] == '%' {
			out = append(out, '%')
			i++
			continue
		}
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}

func disableLiteEphemeralServer(t *testing.T) {
	t.Helper()
	prev := liteEphemeralServerHook
	liteEphemeralServerHook = nil
	t.Cleanup(func() { liteEphemeralServerHook = prev })
}

func TestSR7011RefusesForeignUUPluginFailClosed(t *testing.T) {
	disableLiteEphemeralServer(t)
	sh := newSR7011FakeShell()
	sh.files[QDUUPluginPath] = []byte("\x7fELFstock-uu-binary")
	sh.files[QDUUConfPath] = []byte("version=v1.0.0\n")

	if state, err := checkQDUUPluginSafe(context.Background(), sh); err == nil || state != "foreign" {
		t.Fatalf("checkQDUUPluginSafe(foreign) = (%q, %v), want (foreign, error)", state, err)
	}
	if err := deployQDUUHook(context.Background(), sh, "192.168.5.1"); err == nil {
		t.Fatal("deployQDUUHook must refuse foreign /Plugin/uuplugin")
	}
	if !strings.Contains(string(sh.files[QDUUPluginPath]), "stock-uu-binary") {
		t.Fatal("foreign /Plugin/uuplugin was modified!")
	}

	// SetupSSH must abort before touching foreign /Plugin/uuplugin.
	workDir := t.TempDir()
	blob := syntheticSR7011ConfigBlob(t, "0")
	web := &fakeWeb{
		password:   "pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"},
	}
	deps := Deps{
		NewWeb:     func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("no ssh") },
		Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
		Sleep:      func(context.Context, time.Duration) error { return nil },
	}
	if _, err := SetupSSH(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", TelnetPassword: "tpw", WorkDir: workDir, ProfileID: "sr7011",
	}, deps, SetupSSHOptions{LockUpgrade: true}, nil); err == nil || !strings.Contains(err.Error(), "UU") {
		t.Fatalf("SetupSSH with foreign uuplugin err = %v, want UU refusal", err)
	}
	if !strings.Contains(string(sh.files[QDUUPluginPath]), "stock-uu-binary") {
		t.Fatal("SetupSSH clobbered foreign /Plugin/uuplugin")
	}

	// RestoreFull must also refuse to delete a foreign /Plugin/uuplugin.
	sh.files[SSHMetaPath] = []byte(`{"schema_version":1,"pre_existing_ssh":false,"original_qduu_enable":"0"}`)
	deps.OpenSSH = func(context.Context, Request) (Transport, error) { return sh, nil }
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.5.1", WorkDir: workDir, ProfileID: "sr7011",
	}, deps, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, nil); err == nil || !strings.Contains(err.Error(), "UU") {
		t.Fatalf("RestoreFull with foreign uuplugin err = %v, want UU refusal", err)
	}
	if !strings.Contains(string(sh.files[QDUUPluginPath]), "stock-uu-binary") {
		t.Fatal("RestoreFull deleted foreign /Plugin/uuplugin")
	}
}

func TestSR7011FullLifecycleSetupSSHInstallInspectAndRestore(t *testing.T) {
	disableLiteEphemeralServer(t)
	sh := newSR7011FakeShell()
	workDir := t.TempDir()
	blob := syntheticSR7011ConfigBlob(t, "0")
	web := &fakeWeb{
		password:   "pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000", Hardware: "V1.0"},
	}

	consoleRunning := false
	sshReady := false
	deps := Deps{
		NewWeb:     func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		OpenSSH: func(context.Context, Request) (Transport, error) {
			if !sshReady {
				// Simulate live SSH becoming reachable after start.sh executes.
				sh.mu.Lock()
				hasDropbear := len(sh.files[SSH32Dir+"/dropbear"]) > 0
				hasStart := len(sh.files[SSH32Dir+"/start.sh"]) > 0
				sh.mu.Unlock()
				if hasDropbear && hasStart {
					sshReady = true
					sh.sshVerified = true
					return sh, nil
				}
				return nil, errors.New("ssh not ready")
			}
			return sh, nil
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			switch port {
			case WebPort:
				return true
			case TelnetPort:
				return sh.telnet["Lan_Enable"] == "1"
			case SSHPort:
				return sshReady
			case ConsolePort:
				return consoleRunning
			default:
				return false
			}
		},
		ProbeConsoleHTTP: func(context.Context, string, int, time.Duration) error {
			if consoleRunning {
				return nil
			}
			return errors.New("not running")
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:           "192.168.5.1",
		WebPassword:    "pw",
		TelnetPassword: "tpw",
		WorkDir:        workDir,
		ProfileID:      "auto",
	}

	// 1) SetupSSH (auto-detects sr7011, deploys static ARM64 dropbear + QDCfg hook,
	//    verifies SSH BEFORE enabling QDCfg.QdUUplugindEnable=1, closes Telnet).
	sshRes, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(sr7011): %v", err)
	}
	if !sshRes.Verified || !sshRes.TelnetClosed || sshRes.PluginInfoRow != -1 {
		t.Fatalf("unexpected sshRes: %+v", sshRes)
	}
	if sh.qduuSetAtSSH != "after-ssh-verify" || sh.qduuEnable != "1" {
		t.Fatalf("QDCfg enabled at %q (val=%q), want after-ssh-verify (val=1)", sh.qduuSetAtSSH, sh.qduuEnable)
	}
	if string(sh.files[QDUUConfPath]) != "version=v99.0.0\n" {
		t.Fatalf("uu.conf = %q, want version=v99.0.0\\n", string(sh.files[QDUUConfPath]))
	}
	if !strings.Contains(string(sh.files[QDUUPluginPath]), QDUUHookVersion) {
		t.Fatalf("uuplugin missing hook marker: %s", string(sh.files[QDUUPluginPath]))
	}
	if sh.pluginInfoCalls != 0 {
		t.Fatalf("SetupSSH on SR7011 must never touch PluginInfo (calls=%d)", sh.pluginInfoCalls)
	}
	if _, ok := sh.files[SSH32Dir+"/dropbear"]; !ok {
		t.Fatal("missing unpacked /Plugin/ssh32/dropbear")
	}
	if _, ok := sh.files[SSH32Dir+"/dbd/authorized_keys"]; !ok {
		t.Fatal("missing /Plugin/ssh32/dbd/authorized_keys")
	}
	if sh.telnet["Lan_Enable"] != "0" || sh.telnet["TS_Enable"] != "0" {
		t.Fatalf("telnet not closed after SSH verified: %+v", sh.telnet)
	}

	// 2) InstallZTEPlus (Direct-ELF onto /Plugin JFFS2, zero PluginInfo calls).
	tmpDir := t.TempDir()
	daemonPath := filepath.Join(tmpDir, "zteplus.xz")
	if err := os.WriteFile(daemonPath, []byte("synthetic-daemon-xz"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh.decompressedSize[QDUUStageDir+"/zteplus.xz"] = 9 * MiB

	// Flip consoleRunning once start.sh is triggered.
	origDepsProbe := deps.Probe
	deps.Probe = func(ctx context.Context, host string, port int, timeout time.Duration) bool {
		if port == ConsolePort {
			sh.mu.Lock()
			for _, c := range sh.cmds {
				if strings.Contains(c, "(/bin/sh /Plugin/apps/zteplus/start.sh") {
					consoleRunning = true
					break
				}
			}
			sh.mu.Unlock()
		}
		if port == SSHPort && sshReady {
			sh.mu.Lock()
			_, hasDropbear := sh.files[SSH32Dir+"/dropbear"]
			sh.mu.Unlock()
			if !hasDropbear {
				sshReady = false
			}
		}
		return origDepsProbe(ctx, host, port, timeout)
	}

	instRes, err := InstallZTEPlus(context.Background(), req, deps, InstallOptions{
		ZteplusXZPath: daemonPath,
		Mode:          "bypass",
	}, nil)
	if err != nil {
		t.Fatalf("InstallZTEPlus(sr7011): %v", err)
	}
	if !instRes.Installed || instRes.PluginInfoRow != -1 {
		t.Fatalf("unexpected instRes: %+v", instRes)
	}
	for _, want := range []string{
		QDUUZteplusELF,
		QDUUZteplusELF + ".sha256",
	} {
		if _, ok := sh.files[want]; !ok {
			t.Fatalf("missing Direct-ELF artifact %s", want)
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal(sh.files[ConfigPath], &cfg); err != nil {
		t.Fatalf("parse config.json: %v", err)
	}
	if _, hasCore := cfg["core"]; hasCore {
		t.Fatalf("de-proxied config.json must not include core block: %+v", cfg["core"])
	}
	if sh.pluginInfoCalls != 0 {
		t.Fatalf("InstallZTEPlus on SR7011 must never touch PluginInfo (calls=%d)", sh.pluginInfoCalls)
	}
	if sh.ybbTouched {
		t.Fatal("stock /Plugin/ybb was touched!")
	}
	assertNoSR7011BannedApplets(t, "InstallZTEPlus start.sh", string(sh.files[AppDir+"/start.sh"]))
	assertNoSR7011BannedApplets(t, "InstallZTEPlus stop.sh", string(sh.files[AppDir+"/stop.sh"]))

	// 3) Inspect reports sr7011, full tier, Direct-ELF installed, QDCfg=1, uuplugin=zteplus.
	inspRes, err := Inspect(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("Inspect(sr7011): %v", err)
	}
	if inspRes.ProfileID != "sr7011" || inspRes.SupportTier != "full" || !inspRes.ZTEPlus.Installed {
		t.Fatalf("unexpected Inspect result: %+v", inspRes)
	}
	var sawQDUUFact, sawDirectFact bool
	for _, f := range inspRes.Facts {
		if f.Name == "QDCfg 自启" && strings.Contains(f.Value, "QdUUplugindEnable=1") {
			sawQDUUFact = true
		}
		if f.Name == "安装形态" && strings.Contains(f.Value, "Direct-ELF") {
			sawDirectFact = true
		}
	}
	if !sawQDUUFact || !sawDirectFact {
		t.Fatalf("Inspect missing SR7011 facts (qduu=%v direct=%v): %+v", sawQDUUFact, sawDirectFact, inspRes.Facts)
	}

	// 4) RestoreStandard removes ZTEPlus but KEEPS SSH, uuplugin, uu.conf, QDCfg=1, and /Plugin/ybb.
	stdRes, err := RestoreStock(context.Background(), req, deps, RestoreOptions{Tier: RestoreStandard}, nil)
	if err != nil {
		t.Fatalf("RestoreStandard(sr7011): %v", err)
	}
	if !stdRes.SSHKept || stdRes.Partial {
		t.Fatalf("unexpected RestoreStandard result: %+v", stdRes)
	}
	if sh.dirs[PkgDir] || sh.dirs[AppDir] {
		t.Fatal("RestoreStandard left /Plugin/zteplus or /Plugin/apps/zteplus")
	}
	if _, ok := sh.files[SSH32Dir+"/dropbear"]; !ok {
		t.Fatal("RestoreStandard removed /Plugin/ssh32/dropbear")
	}
	if _, ok := sh.files[QDUUPluginPath]; !ok || sh.qduuEnable != "1" {
		t.Fatalf("RestoreStandard must keep uuplugin and QDCfg=1 (enable=%q)", sh.qduuEnable)
	}
	if sh.ybbTouched {
		t.Fatal("stock /Plugin/ybb was touched during RestoreStandard!")
	}

	// 5) RestoreFull removes ssh32, ZTEPlus uuplugin & uu.conf, restores QDCfg=0 & switches, keeps /Plugin/ybb!
	fullRes, err := RestoreStock(context.Background(), req, deps, RestoreOptions{
		Tier:        RestoreFull,
		ConfirmFull: true,
	}, nil)
	if err != nil {
		t.Fatalf("RestoreFull(sr7011): %v", err)
	}
	if fullRes.SSHKept || !fullRes.TelnetClosed || fullRes.Partial {
		t.Fatalf("unexpected RestoreFull result: %+v", fullRes)
	}
	if sh.qduuEnable != "0" {
		t.Fatalf("RestoreFull left QDCfg.QdUUplugindEnable=%q, want 0", sh.qduuEnable)
	}
	if _, ok := sh.files[QDUUPluginPath]; ok {
		t.Fatal("RestoreFull left ZTEPlus /Plugin/uuplugin")
	}
	if _, ok := sh.files[QDUUConfPath]; ok {
		t.Fatal("RestoreFull left /Plugin/uu.conf")
	}
	if _, ok := sh.files[SSH32Dir+"/dropbear"]; ok {
		t.Fatal("RestoreFull left /Plugin/ssh32/dropbear")
	}
	if _, ok := sh.files["/Plugin/ybb/2882303761520109496/ybbplugin"]; !ok || sh.ybbTouched {
		t.Fatal("RestoreFull touched or deleted stock /Plugin/ybb!")
	}
	if sh.pluginInfoCalls != 0 {
		t.Fatalf("SR7011 lifecycle must never touch PluginInfo (calls=%d)", sh.pluginInfoCalls)
	}
	// Audit every executed remote command for BusyBox v1.17.2 banned applets.
	// Allow explicit read-only existence probes (`command -v ...`) and the
	// harmless ROM busybox fallback inside telnet.go's stopTelnetdBody (which
	// falls back immediately to PATH `killall telnetd`).
	sh.mu.Lock()
	cmdsCopy := append([]string(nil), sh.cmds...)
	sh.mu.Unlock()
	for _, c := range cmdsCopy {
		sanitized := strings.ReplaceAll(c, "command -v sha256sum", "")
		sanitized = strings.ReplaceAll(sanitized, "command -v base64", "")
		sanitized = strings.ReplaceAll(sanitized, BusyBox+" killall", "killall")
		assertNoSR7011BannedApplets(t, "remote cmd", sanitized)
	}
}

func TestSR7011DirectELFFlashFloorRejected(t *testing.T) {
	sh := newSR7011FakeShell()
	sh.pluginFreeBytes = 10 * MiB // enough for compressed .xz, NOT enough for JFFS2 Direct-ELF (70% of 12 MiB = 8.4 MiB) + 2.5 MiB floor
	sh.decompressedSize[QDUUStageDir+"/zteplus.xz"] = 12 * MiB

	tmpDir := t.TempDir()
	daemonPath := filepath.Join(tmpDir, "zteplus.xz")
	if err := os.WriteFile(daemonPath, []byte("small-daemon-xz"), 0o600); err != nil {
		t.Fatal(err)
	}

	blob := syntheticSR7011ConfigBlob(t, "0")
	deps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{password: "pw", configBlob: blob, deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}}
		},
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	_, err := InstallZTEPlus(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011",
	}, deps, InstallOptions{
		ZteplusXZPath: daemonPath,
	}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("expected ErrFlashFloor when Direct-ELF exceeds /Plugin floor, got %v", err)
	}
	if _, ok := sh.files[QDUUZteplusELF]; ok {
		t.Fatal("Direct-ELF binary should not have been written when floor exceeded")
	}
}

func TestSR7011ResetPanelPasswordDirectELFAndFallback(t *testing.T) {
	// Path 1: Direct-ELF ctl socket via auto-profile boardtype resolution.
	sh := newSR7011FakeShell()
	sh.files[ConfigPath] = []byte(`{"listen":"0.0.0.0:9099","auth":{"setup_complete":true,"password_hash":"old"}}`)
	var ctlCmds []string
	origRun := sh.Run
	_ = origRun
	tr1 := &sr7011PWTransport{
		sr7011FakeShell: sh,
		onCtlCheck: func(cmd string) (string, string, int, error) {
			ctlCmds = append(ctlCmds, cmd)
			if strings.Contains(cmd, "ctl.sock") {
				return QDUUZteplusELF + "\n", "", 0, nil
			}
			if strings.Contains(cmd, "ctl auth reset-password") {
				return `{"ok":true}`, "", 0, nil
			}
			return "", "", 0, nil
		},
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr1, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	res1, err := ResetPanelPassword(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, deps,
		ResetPanelPasswordOptions{NewPassword: "StrongPassword123!"}, nil)
	if err != nil {
		t.Fatalf("ResetPanelPassword Path 1 (sr7011): %v", err)
	}
	if res1.Path != "ctl" || !res1.ConsoleOpen {
		t.Fatalf("unexpected Path 1 result: %+v", res1)
	}
	sawDirectCtl := false
	for _, c := range ctlCmds {
		if strings.Contains(c, QDUUZteplusELF+" ctl auth reset-password") {
			sawDirectCtl = true
		}
		assertNoSR7011BannedApplets(t, "ResetPanelPassword Path 1 cmd", c)
	}
	if !sawDirectCtl {
		t.Fatalf("expected Direct-ELF ctl invocation, got %v", ctlCmds)
	}

	// Path 2: Fallback config rewrite uses grep (no BusyBox), stopZTEPlusProcessCmd, and startZTEPlusDetachedCmd.
	sh2 := newSR7011FakeShell()
	sh2.files[ConfigPath] = []byte(`{"listen":"0.0.0.0:9099","auth":{"setup_complete":true,"password_hash":"old","session_epoch":2}}`)
	var p2Cmds []string
	startSeen := ""
	tr2 := &sr7011PWTransport{
		sr7011FakeShell: sh2,
		onCtlCheck: func(cmd string) (string, string, int, error) {
			p2Cmds = append(p2Cmds, cmd)
			switch {
			case strings.Contains(cmd, "ctl.sock"):
				return "", "", 0, nil
			case strings.Contains(cmd, "ps 2>/dev/null"):
				return "1234 /Plugin/zteplus/bin/zteplus\n", "", 0, nil
			case strings.Contains(cmd, "mv "+ConfigPath+".pwtmp "+ConfigPath):
				sh2.files[ConfigPath] = sh2.files[ConfigPath+".pwtmp"]
				return "", "", 0, nil
			case strings.Contains(cmd, "start.sh"):
				startSeen = cmd
				return "", "", 0, nil
			}
			return "", "", 0, nil
		},
	}
	probeCount := 0
	deps2 := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr2, nil },
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			if port == ConsolePort {
				probeCount++
				return probeCount >= 2 // trigger ps fallback check then succeed after restart
			}
			return false
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	res2, err := ResetPanelPassword(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, deps2,
		ResetPanelPasswordOptions{Clear: true}, nil)
	if err != nil {
		t.Fatalf("ResetPanelPassword Path 2 (sr7011): %v", err)
	}
	if res2.Path != "config" || !res2.Restarted || !res2.ConsoleOpen {
		t.Fatalf("unexpected Path 2 result: %+v", res2)
	}
	if startSeen == "" {
		t.Fatal("expected Path 2 restart command")
	}
	assertPOSIXShellSyntax(t, "ResetPanelPassword Path 2 start", startSeen)
	for _, c := range p2Cmds {
		assertNoSR7011BannedApplets(t, "ResetPanelPassword Path 2 cmd", c)
	}
}

type sr7011PWTransport struct {
	*sr7011FakeShell
	onCtlCheck func(cmd string) (string, string, int, error)
}

func (p *sr7011PWTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "ctl.sock") ||
		strings.Contains(cmd, "ctl auth reset-password") ||
		strings.Contains(cmd, "ps 2>/dev/null") ||
		strings.Contains(cmd, "mv "+ConfigPath+".pwtmp "+ConfigPath) ||
		strings.Contains(cmd, "start.sh") {
		return p.onCtlCheck(cmd)
	}
	return p.sr7011FakeShell.Run(ctx, cmd)
}

func TestSR7011RestoreFullWithConfigBinDeletesHookAndRejectsDirtyQDCfg(t *testing.T) {
	disableLiteEphemeralServer(t)
	workDir := t.TempDir()
	cleanBlob := syntheticSR7011ConfigBlob(t, "0")
	dirtySRBlob := syntheticSR7011ConfigBlob(t, "1")
	writeCfg := func(name string, blob []byte) string {
		p := filepath.Join(workDir, name)
		if err := os.WriteFile(p, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cleanPath := writeCfg("clean-sr7011.bin", cleanBlob)
	dirtySRPath := writeCfg("dirty-sr7011.bin", dirtySRBlob)

	// 1) Reject dirty SR7011 config.bin (QdUUplugindEnable=1) when KeepSSH=false.
	web := &fakeWeb{password: "pw", configBlob: cleanBlob, deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}}
	sh := newSR7011FakeShell()
	sh.files[QDUUPluginPath] = []byte("#!/bin/sh\n" + QDUUHookVersion + "\n")
	sh.files[QDUUConfPath] = []byte(QDUUConfContent)
	sh.files[SSHMetaPath] = []byte(`{"schema_version":1,"pre_existing_ssh":false,"original_qduu_enable":"0"}`)
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr7011",
	}, deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: dirtySRPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "QdUUplugindEnable=1") {
		t.Fatalf("expected dirty SR7011 QDCfg rejection, got %v", err)
	}
	if len(web.uploaded) != 0 {
		t.Fatal("dirty SR7011 config.bin must not be uploaded")
	}

	// 2) Reject dirty E2631 config.bin (OwdptsplugindEnable=1) when KeepSSH=false.
	e26, ok := ztecfg.ProfileByID("e2631")
	if !ok {
		t.Fatal("e2631 profile missing")
	}
	dirtyE26XML := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl><Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="OwdptsplugindEnable" val="1"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl></DB>`)
	dirtyE26Blob, err := ztecfg.Encode(dirtyE26XML, e26.Keys[0], e26.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode dirty E2631: %v", err)
	}
	dirtyE26Path := writeCfg("dirty-e2631.bin", dirtyE26Blob)
	webE26 := &fakeWeb{password: "pw", configBlob: dirtyE26Blob, deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.1B1.8000"}}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "e2631",
	}, Deps{
		NewWeb: func(Request) WebAPI { return webE26 },
		Probe:  func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:  func(context.Context, time.Duration) error { return nil },
	}, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: dirtyE26Path,
	}, nil); err == nil || !strings.Contains(err.Error(), "OwdptsplugindEnable=1") {
		t.Fatalf("expected dirty E2631 QDCfg rejection, got %v", err)
	}

	// 3) Foreign /Plugin/uuplugin fails closed BEFORE UploadConfig.
	shForeign := newSR7011FakeShell()
	shForeign.files[QDUUPluginPath] = []byte("\x7fELFstock-uu")
	shForeign.files[QDUUConfPath] = []byte("version=v1.0.0\n")
	shForeign.files[SSHMetaPath] = []byte(`{"schema_version":1,"pre_existing_ssh":false,"original_qduu_enable":"0"}`)
	webForeign := &fakeWeb{password: "pw", configBlob: cleanBlob, deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr7011",
	}, Deps{
		NewWeb:  func(Request) WebAPI { return webForeign },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shForeign, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cleanPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "UU") {
		t.Fatalf("expected foreign uuplugin refusal before UploadConfig, got %v", err)
	}
	if len(webForeign.uploaded) != 0 {
		t.Fatal("UploadConfig ran despite foreign /Plugin/uuplugin")
	}

	// 4) Valid clean config.bin deletes /Plugin/uuplugin & /Plugin/uu.conf after UploadConfig.
	res, err := RestoreStock(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr7011",
	}, deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cleanPath,
	}, nil)
	if err != nil {
		t.Fatalf("RestoreFull+RestoreConfigBin(sr7011): %v", err)
	}
	if !res.Rebooted || res.SSHKept || !res.TelnetClosed || res.Partial {
		t.Fatalf("unexpected RestoreFull+RestoreConfigBin result: %+v", res)
	}
	if _, ok := sh.files[QDUUPluginPath]; ok {
		t.Fatal("RestoreFull+RestoreConfigBin left /Plugin/uuplugin")
	}
	if _, ok := sh.files[QDUUConfPath]; ok {
		t.Fatal("RestoreFull+RestoreConfigBin left /Plugin/uu.conf")
	}
}

func TestSR7011SetTelnetOffAutoProfileAndNoBannedApplets(t *testing.T) {
	sh := newSR7011FakeShell()
	deps := Deps{
		OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("no ssh") },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == TelnetPort && sh.telnet["Lan_Enable"] == "1"
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	res, err := SetTelnet(context.Background(), Request{
		Host: "192.168.5.1", TelnetPassword: "tpw", ProfileID: "auto",
	}, deps, false, nil)
	if err != nil {
		t.Fatalf("SetTelnet(false) over telnet auto: %v", err)
	}
	if res.Path != "telnet" || !res.Verified {
		t.Fatalf("unexpected SetTelnet result: %+v", res)
	}
	for _, c := range sh.cmds {
		assertNoSR7011BannedApplets(t, "SetTelnet(false) sr7011 cmd", c)
	}
}

func TestOptionalRandomUpgradeSwitchLockRestoreAndAbsentOnBE5100(t *testing.T) {
	// 1) SR7011 WITH CloudServer.RandomUpgrade=1: locked to 0 and restored to 1.
	sh := newSR7011FakeShell()
	sh.switches["CloudServer.RandomUpgrade"] = "1"
	sh.dirs[SSH32Dir] = true
	sh.blockDownload = true
	sh.blockUpload = true
	workDir := t.TempDir()
	lockDeps := Deps{
		OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("no ssh") },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:      func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == TelnetPort },
		Sleep:      func(context.Context, time.Duration) error { return nil },
	}
	lockRes, err := LockUpgradeSwitches(context.Background(), Request{
		Host: "192.168.5.1", TelnetPassword: "tpw", WorkDir: workDir, ProfileID: "auto",
	}, lockDeps, nil)
	if err != nil {
		t.Fatalf("LockUpgradeSwitches(sr7011 over telnet): %v", err)
	}
	if lockRes.Total != 5 || lockRes.Changed != 5 || sh.switches["CloudServer.RandomUpgrade"] != "0" {
		t.Fatalf("unexpected lockRes=%+v switches=%+v", lockRes, sh.switches)
	}
	if lockRes.OriginalSwitches["CloudServer.RandomUpgrade"] != "1" {
		t.Fatalf("OriginalSwitches missing RandomUpgrade=1: %+v", lockRes.OriginalSwitches)
	}
	if sh.downloadCalls != 0 || sh.uploadBytesCalls != 0 {
		t.Fatalf("LockUpgradeSwitches on SR7011 over Telnet must use Lite helpers (dl=%d ul=%d)", sh.downloadCalls, sh.uploadBytesCalls)
	}
	if _, ok := sh.files[SSHMetaPath]; !ok {
		t.Fatal("expected SSHMetaPath written via uploadFileLite")
	}
	restored, err := restoreUpgradeSwitches(context.Background(), sh, lockRes.OriginalSwitches)
	if err != nil {
		t.Fatalf("restoreUpgradeSwitches: %v", err)
	}
	if sh.switches["CloudServer.RandomUpgrade"] != "1" || len(restored) != 5 {
		t.Fatalf("RandomUpgrade not restored: restored=%v switches=%+v", restored, sh.switches)
	}

	// 2) BE5100 WITHOUT CloudServer.RandomUpgrade: stays 4 switches, never sets RandomUpgrade.
	env := newTestEnv(t)
	delete(env.shell.switches, "CloudServer.RandomUpgrade")
	beRes, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("LockUpgradeSwitches(be5100): %v", err)
	}
	if beRes.Total != 4 {
		t.Fatalf("BE5100 LockUpgradeSwitches Total = %d, want 4 (%+v)", beRes.Total, beRes)
	}
	if _, exists := beRes.OriginalSwitches["CloudServer.RandomUpgrade"]; exists {
		t.Fatalf("BE5100 must not record absent RandomUpgrade: %+v", beRes.OriginalSwitches)
	}
}

func TestSR7011InstallPreflightOverTelnetUsesLiteDownloadForExistingConfig(t *testing.T) {
	sh := newSR7011FakeShell()
	sh.blockDownload = true // simulate telnet.Client where base64 DownloadBytes fails
	sh.files[ConfigPath] = []byte(`{"listen":"0.0.0.0:9099","auth":{"setup_complete":true}}`)
	sh.files[RulesDir+"/ads.txt"] = []byte("0.0.0.0 ads.example\n")

	tmpDir := t.TempDir()
	daemonPath := filepath.Join(tmpDir, "zteplus.xz")
	if err := os.WriteFile(daemonPath, []byte("synthetic-daemon-xz"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := t.TempDir()
	opts := InstallOptions{ZteplusXZPath: daemonPath}
	pf, err := runInstallPreflight(context.Background(), Request{
		Host: "192.168.5.1", WorkDir: t.TempDir(), ProfileID: "sr7011",
	}, Deps{}, &opts, sh, backupDir, "sr7011", "auto", 0, nil, nil)
	if err != nil {
		t.Fatalf("runInstallPreflight over non-base64 transport: %v", err)
	}
	if !pf.preserveConfig || !pf.hasExistingConfig {
		t.Fatalf("expected preserveConfig=true, got %+v", pf)
	}
	if sh.downloadCalls != 0 {
		t.Fatalf("runInstallPreflight called base64 DownloadBytes %d times on SR7011", sh.downloadCalls)
	}
	gotBak, err := os.ReadFile(filepath.Join(backupDir, "zteplus-config.json.bak"))
	if err != nil || string(gotBak) != string(sh.files[ConfigPath]) {
		t.Fatalf("backup config mismatch: err=%v got=%q", err, string(gotBak))
	}
}

func TestSR7011BannedAppletRegexCatchesGrepX(t *testing.T) {
	for _, bad := range []string{
		`iptables -S | grep -Fx -- "-A FORWARD foo"`,
		`grep -x "exact" /tmp/a`,
		`grep -F -x "exact" /tmp/a`,
		`grep -xF "exact" /tmp/a`,
	} {
		matched := false
		for _, re := range sr7011BannedAppletREs {
			if re.MatchString(bad) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("sr7011BannedAppletREs failed to catch %q", bad)
		}
	}
	// Ensure valid awk/grep -F commands pass cleanly.
	assertNoSR7011BannedApplets(t, "sideStoreCleanup", sideStoreCleanupCommandForProfile(ztecfg.DeviceProfile{AutostartMode: "qduu"}))
}

func TestSR7011DirectELFRollbackRestoresPreviousELFOnReadinessFailure(t *testing.T) {
	disableLiteEphemeralServer(t)
	sh := newSR7011FakeShell()
	oldDaemon := []byte("\x7fELF-old-working-daemon")
	oldDaemonSHA := []byte("1111111111111111111111111111111111111111111111111111111111111111  zteplus\n")
	sh.dirs[PkgDir] = true
	sh.dirs[BinDir] = true
	sh.dirs[AppDir] = true
	sh.files[QDUUZteplusELF] = append([]byte(nil), oldDaemon...)
	sh.files[QDUUZteplusSHA] = append([]byte(nil), oldDaemonSHA...)
	sh.files[ConfigPath] = []byte(`{"listen":"0.0.0.0:9099","auth":{"setup_complete":true}}`)
	sh.files[QDUUPluginPath] = []byte("#!/bin/sh\n" + QDUUHookVersion + "\n")
	sh.files[QDUUConfPath] = []byte(QDUUConfContent)
	sh.decompressedSize[QDUUStageDir+"/zteplus.xz"] = 4 * MiB

	tmpDir := t.TempDir()
	daemonPath := filepath.Join(tmpDir, "zteplus.xz")
	if err := os.WriteFile(daemonPath, []byte("new-daemon-xz"), 0o600); err != nil {
		t.Fatal(err)
	}
	blob := syntheticSR7011ConfigBlob(t, "1")
	deps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{password: "pw", configBlob: blob, deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}}
		},
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false }, // :9099 never becomes ready!
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	_, err := InstallZTEPlus(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011",
	}, deps, InstallOptions{
		ZteplusXZPath: daemonPath,
	}, nil)
	if err == nil {
		t.Fatal("expected InstallZTEPlus to fail when :9099 never comes up")
	}
	if sh.lnCalls == 0 {
		t.Fatal("expected ln -f hard-link backup before replacing existing Direct-ELFs")
	}
	if !bytes.Equal(sh.files[QDUUZteplusELF], oldDaemon) || !bytes.Equal(sh.files[QDUUZteplusSHA], oldDaemonSHA) {
		t.Fatalf("daemon Direct-ELF or .sha256 was not restored on rollback")
	}
	for f := range sh.files {
		if strings.Contains(f, ".install-bak-") {
			t.Fatalf("rollback left stale backup file %s", f)
		}
	}
}

func TestSR7011InspectAutoDetectOrderingBridgeWarningAndP2Metadata(t *testing.T) {
	sh := newSR7011FakeShell()
	sh.wancXML = `<Tbl name="WANCIP" RowCount="1"><Row No="0"><DM name="WANCName" val="Bridge"/><DM name="ConnType" val="1"/></Row></Tbl>`
	sh.switches["CloudServer.RandomUpgrade"] = "1"
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	ins, err := Inspect(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, deps, nil)
	if err != nil {
		t.Fatalf("Inspect(auto sr7011): %v", err)
	}
	if ins.ProfileID != "sr7011" || sh.pluginInfoCalls != 0 {
		t.Fatalf("Inspect profile=%s pluginInfoCalls=%d, want sr7011 / 0", ins.ProfileID, sh.pluginInfoCalls)
	}
	sawBridgeWarn := false
	for _, w := range ins.Warnings {
		if strings.Contains(w, "AP/桥接/Slave") && strings.Contains(w, "WANCIP.WANCName=Bridge") {
			sawBridgeWarn = true
		}
	}
	if !sawBridgeWarn {
		t.Fatalf("expected AP/bridge/Slave warning in Inspect.Warnings: %v", ins.Warnings)
	}
	// Factory routed SR7011 default (MultiAPCfg Mode=2 Enable=0 + WANCIP WANCName=DHCP)
	// MUST NOT emit a false-positive bridge/AP warning.
	shRouted := newSR7011FakeShell()
	shRouted.multiAPMode = "2"
	depsRouted := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return shRouted, nil },
		Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	insRouted, err := Inspect(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, depsRouted, nil)
	if err != nil {
		t.Fatalf("Inspect(routed sr7011): %v", err)
	}
	for _, w := range insRouted.Warnings {
		if strings.Contains(w, "AP/桥接/Slave") {
			t.Fatalf("factory routed SR7011 (MultiAPCfg Mode=2 Enable=0, WANCName=DHCP) emitted false-positive bridge warning: %v", insRouted.Warnings)
		}
	}
	sawRandom := false
	for _, sw := range ins.Switches {
		if sw.Table == "CloudServer" && sw.Field == "RandomUpgrade" && sw.Open {
			sawRandom = true
		}
	}
	if !sawRandom {
		t.Fatalf("expected CloudServer.RandomUpgrade in Inspect.Switches: %+v", ins.Switches)
	}
	// Ensure zero BE5100 BusyBox references during SSH-only Inspect auto-detect.
	for _, c := range sh.cmds {
		if strings.Contains(c, "/lxc/lxclower/bin/busybox") {
			t.Fatalf("SSH-only Inspect(auto) on SR7011 ran BE5100 BusyBox cmd: %s", c)
		}
	}

	// Config.bin offline inspect surfaces QDCfg.QdUUplugindEnable.
	cfgIns := &InspectResult{ProfileID: "auto"}
	cfgPath := filepath.Join(t.TempDir(), "sr7011.bin")
	if err := os.WriteFile(cfgPath, syntheticSR7011ConfigBlob(t, "1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !PopulateInspectFromConfigBin(cfgIns, cfgPath, "auto") {
		t.Fatal("PopulateInspectFromConfigBin returned false")
	}
	sawQDCfgFact := false
	for _, f := range cfgIns.Facts {
		if strings.Contains(f.Name, "QDCfg") && strings.Contains(f.Value, "QdUUplugindEnable=1") {
			sawQDCfgFact = true
		}
	}
	if !sawQDCfgFact {
		t.Fatalf("expected QDCfg fact from config.bin inspect: %+v", cfgIns.Facts)
	}

	// P2-2: PlanRestore on sr7011 mentions QDCfg / uuplugin instead of PluginInfo.
	plan := PlanRestore(&InspectResult{
		ProfileID: "sr7011", SupportTier: "full",
		SSH:     SSHSection{Open: true, Authenticated: true},
		ZTEPlus: PluginFact{Installed: true},
	}, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, false)
	for _, st := range plan.Steps {
		if strings.Contains(st.Detail, "PluginInfo") {
			t.Fatalf("SR7011 PlanRestore must not mention PluginInfo: %+v", st)
		}
	}

	// P2-2: ProfileOptions exposes AutostartMode & DirectFlashELF.
	var foundSR bool
	for _, opt := range ProfileOptions() {
		if opt.ID == "sr7011" {
			foundSR = true
			if opt.AutostartMode != "qduu" || !opt.DirectFlashELF {
				t.Fatalf("unexpected sr7011 ProfileOption: %+v", opt)
			}
		}
	}
	if !foundSR {
		t.Fatal("sr7011 missing from ProfileOptions()")
	}

	// P2-2: BackupStock records qd_uu_enable in device.json with 0 PluginInfo calls.
	shBk := newSR7011FakeShell()
	shBk.qduuEnable = "1"
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "auto",
	}, Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{password: "pw", configBlob: syntheticSR7011ConfigBlob(t, "1"), deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}}
		},
		OpenSSH: func(context.Context, Request) (Transport, error) { return shBk, nil },
		Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr7011): %v", err)
	}
	if shBk.pluginInfoCalls != 0 {
		t.Fatalf("BackupStock(sr7011) called PluginInfo %d times", shBk.pluginInfoCalls)
	}
	devRaw, err := os.ReadFile(bk.DevicePath)
	if err != nil {
		t.Fatalf("read device.json: %v", err)
	}
	var dev map[string]any
	if err := json.Unmarshal(devRaw, &dev); err != nil {
		t.Fatalf("unmarshal device.json: %v", err)
	}
	if dev["qd_uu_enable"] != "1" {
		t.Fatalf("device.json qd_uu_enable = %v, want 1", dev["qd_uu_enable"])
	}
}

func TestSR7011ChainStockUUFullLifecycleAndGuards(t *testing.T) {
	disableLiteEphemeralServer(t)
	ctx := context.Background()
	stockBin := []byte("\x7fELF-exact-stock-uu-binary-payload")
	stockConf := []byte("version=v1.0.0\n")

	makeDeps := func(sh *sr7011FakeShell, blob []byte, sshReady *bool, consoleRunning *bool) Deps {
		web := &fakeWeb{
			password:   "pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000", Hardware: "V1.0"},
		}
		return Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
			OpenSSH: func(context.Context, Request) (Transport, error) {
				if !*sshReady {
					sh.mu.Lock()
					hasDB := len(sh.files[SSH32Dir+"/dropbear"]) > 0
					hasStart := len(sh.files[SSH32Dir+"/start.sh"]) > 0
					sh.mu.Unlock()
					if hasDB && hasStart {
						*sshReady = true
						sh.sshVerified = true
						return sh, nil
					}
					return nil, errors.New("ssh not ready")
				}
				return sh, nil
			},
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				switch port {
				case WebPort:
					return true
				case TelnetPort:
					return sh.telnet["Lan_Enable"] == "1"
				case SSHPort:
					sh.mu.Lock()
					_, hasDB := sh.files[SSH32Dir+"/dropbear"]
					sh.mu.Unlock()
					if *sshReady && !hasDB {
						*sshReady = false
					}
					return *sshReady
				case ConsolePort:
					sh.mu.Lock()
					running := false
					for _, c := range sh.cmds {
						if strings.Contains(c, "(/bin/sh /Plugin/apps/zteplus/start.sh") {
							running = true
						} else if strings.Contains(c, "/Plugin/apps/zteplus/stop.sh") {
							running = false
						}
					}
					*consoleRunning = running
					sh.mu.Unlock()
					return *consoleRunning
				default:
					return false
				}
			},
			ProbeConsoleHTTP: func(context.Context, string, int, time.Duration) error {
				if *consoleRunning {
					return nil
				}
				return errors.New("not running")
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
	}

	t.Run("full_lifecycle_without_and_with_config_bin", func(t *testing.T) {
		for _, withConfigBin := range []bool{false, true} {
			name := "in_place"
			if withConfigBin {
				name = "with_stock_config_bin"
			}
			t.Run(name, func(t *testing.T) {
				sh := newSR7011FakeShell()
				sh.qduuEnable = "1"
				sh.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
				sh.files[QDUUConfPath] = append([]byte(nil), stockConf...)
				workDir := t.TempDir()
				blob := syntheticSR7011ConfigBlob(t, "1")
				sshReady := false
				consoleRunning := false
				deps := makeDeps(sh, blob, &sshReady, &consoleRunning)
				req := Request{
					Host: "192.168.5.1", WebPassword: "pw", TelnetPassword: "tpw",
					WorkDir: workDir, ProfileID: "auto",
				}

				// 1) Default (ChainStockUU: false) refuses fail-closed and preserves stock UU.
				if _, err := SetupSSH(ctx, req, deps, SetupSSHOptions{LockUpgrade: true}, nil); !errors.Is(err, ErrStockUUConflict) ||
					!strings.Contains(err.Error(), "检测到非 ZTEPlus 的原厂 UU 加速器二进制") ||
					!strings.Contains(err.Error(), "链式共存（Beta）") {
					t.Fatalf("default SetupSSH err = %v, want ErrStockUUConflict with dual resolution", err)
				}
				if !bytes.Equal(sh.files[QDUUPluginPath], stockBin) || !bytes.Equal(sh.files[QDUUConfPath], stockConf) {
					t.Fatal("default refusal modified stock UU files")
				}

				// 2) Inspect before install reports StockUUDetected=true (via Telnet/SSH probe).
				preIns := &InspectResult{ProfileID: "sr7011", SupportTier: "full"}
				collectQDUUSSHFacts(ctx, sh, preIns)
				if !preIns.StockUUDetected || preIns.StockUUChained {
					t.Fatalf("pre-install Inspect flags = detected:%v chained:%v, want true/false", preIns.StockUUDetected, preIns.StockUUChained)
				}

				// 3) SetupSSH with ChainStockUU=true moves stock files and installs V2 chain hook.
				sshRes, err := SetupSSH(ctx, req, deps, SetupSSHOptions{LockUpgrade: true, ChainStockUU: true}, nil)
				if err != nil {
					t.Fatalf("SetupSSH(ChainStockUU=true): %v", err)
				}
				if !sshRes.Verified || !sshRes.TelnetClosed {
					t.Fatalf("unexpected sshRes: %+v", sshRes)
				}
				if !bytes.Equal(sh.files[QDUUStockBackupPath], stockBin) || !bytes.Equal(sh.files[QDUUConfStockBackupPath], stockConf) {
					t.Fatal("stock UU binary or uu.conf was not backed up losslessly")
				}
				if !strings.Contains(string(sh.files[QDUUPluginPath]), QDUUHookChainVersion) {
					t.Fatalf("expected V2 chain hook, got:\n%s", string(sh.files[QDUUPluginPath]))
				}
				if string(sh.files[QDUUConfPath]) != QDUUConfContent {
					t.Fatalf("uu.conf = %q, want %q", string(sh.files[QDUUConfPath]), QDUUConfContent)
				}
				meta, err := readSSHCompanionMetaLite(ctx, sh)
				if err != nil || meta == nil || meta.OriginalQDUUEnable != "1" {
					t.Fatalf("sshMeta OriginalQDUUEnable = %+v (err=%v), want 1", meta, err)
				}

				// 4) InstallZTEPlus with ChainStockUU=true succeeds and preserves OriginalQDUUEnable="1".
				pkgDir := t.TempDir()
				daemonPath := filepath.Join(pkgDir, "zteplus.xz")
				if err := os.WriteFile(daemonPath, []byte("synthetic-daemon-xz"), 0o600); err != nil {
					t.Fatal(err)
				}
				sh.decompressedSize[QDUUStageDir+"/zteplus.xz"] = 9 * MiB
				if _, err := InstallZTEPlus(ctx, req, deps, InstallOptions{
					ZteplusXZPath: daemonPath,
					ChainStockUU:  true,
				}, nil); err != nil {
					t.Fatalf("InstallZTEPlus(ChainStockUU=true): %v", err)
				}

				// 5) Inspect after install sets StockUUChained=true and PlanRestore(RestoreFull) mentions restoring stock UU.
				postIns, err := Inspect(ctx, req, deps, nil)
				if err != nil {
					t.Fatalf("Inspect after chained install: %v", err)
				}
				if !postIns.StockUUChained || postIns.StockUUDetected {
					t.Fatalf("post-install Inspect flags = detected:%v chained:%v, want false/true", postIns.StockUUDetected, postIns.StockUUChained)
				}
				var hookFact string
				for _, f := range postIns.Facts {
					if f.Name == "UU 自启钩子" {
						hookFact = f.Value
					}
				}
				if hookFact != "zteplus (chain-uu)" {
					t.Fatalf("hook fact = %q, want zteplus (chain-uu)", hookFact)
				}
				plan := PlanRestore(postIns, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, false)
				if plan.AlreadyClean {
					t.Fatalf("chained router must not be AlreadyClean: %+v", plan)
				}
				var sawRestoreNote bool
				for _, st := range plan.Steps {
					if st.Key == "ssh" && strings.Contains(st.Detail, "/Plugin/uuplugin") && strings.Contains(st.Detail, "恢复已备份的原厂") {
						sawRestoreNote = true
					}
				}
				if !sawRestoreNote {
					t.Fatalf("PlanRestore(RestoreFull) missing stock UU restore note: %+v", plan.Steps)
				}
				// Even if SSH/ZTEPlus were absent except the chain hook fact, evaluateRestoreState must treat prefix "zteplus" as hookPresent.
				if ev := evaluateRestoreState(&InspectResult{
					ProfileID:   "sr7011",
					SupportTier: "full",
					WebOK:       true,
					Facts:       []SSHFact{{Name: "UU 自启钩子", Value: "zteplus (chain-uu)", OK: true}},
				}, RestoreFull, RestoreOptions{Tier: RestoreFull}); ev.alreadyClean || !ev.hookPresent {
					t.Fatalf("evaluateRestoreState must treat zteplus (chain-uu) as hookPresent: %+v", ev)
				}

				// 6) Repair/reinstall with ChainStockUU=false stays idempotent and never clobbers .zteplus-stock.
				if _, err := InstallZTEPlus(ctx, req, deps, InstallOptions{
					ZteplusXZPath: daemonPath,
					ChainStockUU:  false,
				}, nil); err != nil {
					t.Fatalf("repair InstallZTEPlus(ChainStockUU=false): %v", err)
				}
				if !bytes.Equal(sh.files[QDUUStockBackupPath], stockBin) || !bytes.Equal(sh.files[QDUUConfStockBackupPath], stockConf) {
					t.Fatal("repair install clobbered .zteplus-stock backups")
				}
				if !strings.Contains(string(sh.files[QDUUPluginPath]), QDUUHookChainVersion) {
					t.Fatal("repair install overwrote V2 chain hook")
				}

				// 7) RestoreStandard keeps V2 hook and .zteplus-stock intact.
				if stdRes, err := RestoreStock(ctx, req, deps, RestoreOptions{Tier: RestoreStandard}, nil); err != nil || !stdRes.SSHKept {
					t.Fatalf("RestoreStandard failed: res=%+v err=%v", stdRes, err)
				}
				if !bytes.Equal(sh.files[QDUUStockBackupPath], stockBin) || !bytes.Equal(sh.files[QDUUConfStockBackupPath], stockConf) {
					t.Fatal("RestoreStandard modified .zteplus-stock backups")
				}
				if !strings.Contains(string(sh.files[QDUUPluginPath]), QDUUHookChainVersion) {
					t.Fatal("RestoreStandard removed V2 chain hook")
				}

				// 8) RestoreFull restores exact stock UU binary & uu.conf, removes .zteplus-stock and /Plugin/ssh32, and preserves QDCfg=1.
				restoreOpts := RestoreOptions{Tier: RestoreFull, ConfirmFull: true}
				if withConfigBin {
					cfgPath := filepath.Join(workDir, "stock-with-uu.bin")
					if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
						t.Fatal(err)
					}
					restoreOpts.RestoreConfigBin = true
					restoreOpts.ConfigBinPath = cfgPath
				}
				fullRes, err := RestoreStock(ctx, req, deps, restoreOpts, nil)
				if err != nil {
					t.Fatalf("RestoreFull(%s): %v", name, err)
				}
				if fullRes.SSHKept || !fullRes.TelnetClosed || fullRes.Partial {
					t.Fatalf("unexpected RestoreFull(%s): %+v", name, fullRes)
				}
				if !bytes.Equal(sh.files[QDUUPluginPath], stockBin) {
					t.Fatalf("RestoreFull(%s) uuplugin = %q, want exact stock binary", name, string(sh.files[QDUUPluginPath]))
				}
				if !bytes.Equal(sh.files[QDUUConfPath], stockConf) {
					t.Fatalf("RestoreFull(%s) uu.conf = %q, want exact stock conf", name, string(sh.files[QDUUConfPath]))
				}
				if _, ok := sh.files[QDUUStockBackupPath]; ok {
					t.Fatal("RestoreFull left uuplugin.zteplus-stock behind")
				}
				if _, ok := sh.files[QDUUConfStockBackupPath]; ok {
					t.Fatal("RestoreFull left uu.conf.zteplus-stock behind")
				}
				if _, ok := sh.files[SSH32Dir+"/dropbear"]; ok {
					t.Fatal("RestoreFull left /Plugin/ssh32/dropbear behind")
				}
				if sh.qduuEnable != "1" {
					t.Fatalf("RestoreFull QDCfg.QdUUplugindEnable = %q, want preserved 1", sh.qduuEnable)
				}
			})
		}
	})

	t.Run("rollback_on_deploy_and_enable_and_ssh_verify_failures", func(t *testing.T) {
		// a) Hook upload fails after stock bin & conf were moved.
		sh1 := newSR7011FakeShell()
		sh1.qduuEnable = "0"
		sh1.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh1.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		sh1.failUploadPath = QDUUPluginPath
		var q1 qduuChanges
		if err := q1.enableWithOptions(ctx, sh1, "192.168.5.1", true); err == nil {
			t.Fatal("expected deploy failure when uploading hook")
		}
		if err := q1.rollbackWithErr(ctx, sh1); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sh1.files[QDUUPluginPath], stockBin) || !bytes.Equal(sh1.files[QDUUConfPath], stockConf) {
			t.Fatal("deploy rollback did not restore exact stock UU files")
		}
		if _, ok := sh1.files[QDUUStockBackupPath]; ok {
			t.Fatal("deploy rollback left uuplugin.zteplus-stock")
		}
		if _, ok := sh1.files[QDUUConfStockBackupPath]; ok {
			t.Fatal("deploy rollback left uu.conf.zteplus-stock")
		}

		// b) QDCfg enable fails after deploy succeeded.
		sh2 := newSR7011FakeShell()
		sh2.qduuEnable = "0"
		sh2.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh2.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		sh2.failQDUUSet = true
		var q2 qduuChanges
		if err := q2.enableWithOptions(ctx, sh2, "192.168.5.1", true); err == nil {
			t.Fatal("expected enable failure when QDCfg set fails")
		}
		if err := q2.rollbackWithErr(ctx, sh2); err == nil || !strings.Contains(err.Error(), "QDCfg") {
			t.Fatalf("expected rollback to report the injected switch failure: %v", err)
		}
		if !bytes.Equal(sh2.files[QDUUPluginPath], stockBin) || !bytes.Equal(sh2.files[QDUUConfPath], stockConf) || sh2.qduuEnable != "0" {
			t.Fatal("enable rollback did not restore exact stock UU files and QDCfg=0")
		}
		if _, ok := sh2.files[QDUUStockBackupPath]; ok {
			t.Fatal("enable rollback left uuplugin.zteplus-stock")
		}

		// c) setupStaticARM64SSH fails SSH verification after startup.deploy backed up stock UU.
		sh3 := newSR7011FakeShell()
		sh3.qduuEnable = "0"
		sh3.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh3.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		sr, _ := ztecfg.ProfileByID("sr7011")
		_, err := setupStaticARM64SSH(ctx, Request{Host: "192.168.5.1", WorkDir: t.TempDir(), ProfileID: "sr7011"}, Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh login failed") },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, SetupSSHOptions{ChainStockUU: true}, sr, nil, sh3, true, nil, nil)
		if !errors.Is(err, ErrSSHNotVerified) {
			t.Fatalf("expected ErrSSHNotVerified, got %v", err)
		}
		if !bytes.Equal(sh3.files[QDUUPluginPath], stockBin) || !bytes.Equal(sh3.files[QDUUConfPath], stockConf) {
			t.Fatal("setupStaticARM64SSH rollback did not restore exact stock UU files")
		}
		if _, ok := sh3.files[QDUUStockBackupPath]; ok {
			t.Fatal("setupStaticARM64SSH rollback left uuplugin.zteplus-stock")
		}

		// d) setupStaticARM64SSH fails during startup.activate AFTER verify SSH opens;
		// rollback must execute on the open verify transport BEFORE verify.Close().
		sh4 := newSR7011FakeShell()
		sh4.qduuEnable = "0"
		sh4.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh4.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		sh4.failQDUUSet = true
		var verifyClosed bool
		verifyWrap := &closeGuardTransport{Transport: sh4, closed: &verifyClosed}
		_, err = setupStaticARM64SSH(ctx, Request{Host: "192.168.5.1", WorkDir: t.TempDir(), ProfileID: "sr7011"}, Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return verifyWrap, nil },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, SetupSSHOptions{ChainStockUU: true}, sr, nil, sh4, true, nil, nil)
		if err == nil {
			t.Fatal("expected setupStaticARM64SSH failure when startup.activate fails")
		}
		if !verifyClosed {
			t.Fatal("verify transport was not closed after rollback")
		}
		if !bytes.Equal(sh4.files[QDUUPluginPath], stockBin) || !bytes.Equal(sh4.files[QDUUConfPath], stockConf) {
			t.Fatal("activate-failure rollback did not restore exact stock UU files before closing verify transport")
		}
		if _, ok := sh4.files[QDUUStockBackupPath]; ok {
			t.Fatal("activate-failure rollback left uuplugin.zteplus-stock")
		}
	})

	t.Run("guards_no_backup_clobber_dir_refusal_and_conf_only_edge_case", func(t *testing.T) {
		// Foreign uuplugin + pre-existing uuplugin.zteplus-stock must fail closed without clobbering.
		shClobber := newSR7011FakeShell()
		prevBackup := []byte("\x7fELF-earlier-backup")
		shClobber.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		shClobber.files[QDUUStockBackupPath] = append([]byte(nil), prevBackup...)
		if err := deployQDUUHookWithOptions(ctx, shClobber, "192.168.5.1", true); err == nil {
			t.Fatal("expected refusal when uuplugin.zteplus-stock already exists")
		}
		if !bytes.Equal(shClobber.files[QDUUStockBackupPath], prevBackup) || !bytes.Equal(shClobber.files[QDUUPluginPath], stockBin) {
			t.Fatal("guard clobbered existing backup or foreign binary")
		}

		// Directory at /Plugin/uuplugin must fail closed even with ChainStockUU=true.
		shDir := newSR7011FakeShell()
		shDir.dirs[QDUUPluginPath] = true
		if err := deployQDUUHookWithOptions(ctx, shDir, "192.168.5.1", true); err == nil || errors.Is(err, ErrStockUUConflict) {
			t.Fatalf("directory at uuplugin err = %v, want non-conflict fail-closed error", err)
		}

		// Edge case: uuplugin absent + foreign uu.conf.
		shConfOnly := newSR7011FakeShell()
		shConfOnly.qduuEnable = "0"
		shConfOnly.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		insConf := &InspectResult{ProfileID: "sr7011", SupportTier: "full"}
		collectQDUUSSHFacts(ctx, shConfOnly, insConf)
		if !insConf.StockUUDetected {
			t.Fatalf("expected StockUUDetected=true for isolated foreign uu.conf: %+v", insConf)
		}
		if err := deployQDUUHookWithOptions(ctx, shConfOnly, "192.168.5.1", true); err != nil {
			t.Fatalf("conf-only chain deploy failed: %v", err)
		}
		if !bytes.Equal(shConfOnly.files[QDUUConfStockBackupPath], stockConf) || string(shConfOnly.files[QDUUConfPath]) != QDUUConfContent {
			t.Fatal("conf-only deploy did not back up stock uu.conf and write QDUUConfContent")
		}
		if !strings.Contains(string(shConfOnly.files[QDUUPluginPath]), QDUUHookVersion) {
			t.Fatal("conf-only deploy should install V1 hook when no stock binary exists")
		}
		if err := disableQDUUAutostart(ctx, shConfOnly, "0"); err != nil {
			t.Fatalf("conf-only disableQDUUAutostart failed: %v", err)
		}
		if !bytes.Equal(shConfOnly.files[QDUUConfPath], stockConf) {
			t.Fatal("conf-only restore did not restore original uu.conf")
		}
		if _, ok := shConfOnly.files[QDUUPluginPath]; ok {
			t.Fatal("conf-only restore left ZTEPlus uuplugin behind")
		}
		if _, ok := shConfOnly.files[QDUUConfStockBackupPath]; ok {
			t.Fatal("conf-only restore left uu.conf.zteplus-stock behind")
		}

		// Clean router with ChainStockUU=true creates NO .zteplus-stock backups (identical V1).
		shClean := newSR7011FakeShell()
		if err := deployQDUUHookWithOptions(ctx, shClean, "192.168.5.1", true); err != nil {
			t.Fatalf("clean deploy with ChainStockUU=true failed: %v", err)
		}
		if !strings.Contains(string(shClean.files[QDUUPluginPath]), QDUUHookVersion) {
			t.Fatal("clean router should still receive V1 hook")
		}
		if _, ok := shClean.files[QDUUStockBackupPath]; ok {
			t.Fatal("clean router must not create uuplugin.zteplus-stock")
		}
	})

	t.Run("install_propagates_chain_stock_uu_to_auto_ssh", func(t *testing.T) {
		sh := newSR7011FakeShell()
		sh.qduuEnable = "1"
		sh.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		sh.decompressedSize[QDUUStageDir+"/zteplus.xz"] = 9 * MiB
		sshReady := false
		consoleRunning := false
		deps := makeDeps(sh, syntheticSR7011ConfigBlob(t, "1"), &sshReady, &consoleRunning)
		daemonPath := filepath.Join(t.TempDir(), "zteplus.xz")
		if err := os.WriteFile(daemonPath, []byte("synthetic-daemon-xz"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := InstallZTEPlus(ctx, Request{
			Host: "192.168.5.1", WebPassword: "pw", TelnetPassword: "tpw",
			WorkDir: t.TempDir(), ProfileID: "auto",
		}, deps, InstallOptions{
			ZteplusXZPath:    daemonPath,
			SetupSSHIfNeeded: true,
			ChainStockUU:     true,
		}, nil)
		if err != nil || !res.Installed {
			t.Fatalf("InstallZTEPlus auto-SSH with ChainStockUU=true failed: res=%+v err=%v", res, err)
		}
		if !bytes.Equal(sh.files[QDUUStockBackupPath], stockBin) || !strings.Contains(string(sh.files[QDUUPluginPath]), QDUUHookChainVersion) {
			t.Fatal("InstallZTEPlus did not propagate ChainStockUU into auto-run SetupSSH")
		}
	})

	t.Run("restore_config_bin_restores_stock_uu_before_upload_and_rolls_back_on_reject", func(t *testing.T) {
		workDir := t.TempDir()
		stockCfgPath := filepath.Join(workDir, "stock-sr7011-uu.bin")
		if err := os.WriteFile(stockCfgPath, syntheticSR7011ConfigBlob(t, "1"), 0o600); err != nil {
			t.Fatal(err)
		}
		stockMeta := []byte(`{"schema_version":1,"pre_existing_ssh":false,"original_qduu_enable":"1"}`)

		// a) UploadConfig succeeds: stock UU must ALREADY be restored before UploadConfig runs,
		// so even if post-upload SSH drops during reboot, stock UU is never left stranded.
		shOK := newSR7011FakeShell()
		shOK.qduuEnable = "1"
		shOK.files[QDUUPluginPath] = []byte(qduuChainHookScript)
		shOK.files[QDUUConfPath] = []byte(QDUUConfContent)
		shOK.files[QDUUStockBackupPath] = append([]byte(nil), stockBin...)
		shOK.files[QDUUConfStockBackupPath] = append([]byte(nil), stockConf...)
		shOK.files[SSHMetaPath] = stockMeta
		var sawStockAtUpload bool
		var dropAfterUpload bool
		webOK := &hookedUploadWeb{
			fakeWeb: fakeWeb{
				password:   "pw",
				configBlob: syntheticSR7011ConfigBlob(t, "1"),
				deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"},
			},
			onUpload: func() error {
				sawStockAtUpload = bytes.Equal(shOK.files[QDUUPluginPath], stockBin) &&
					bytes.Equal(shOK.files[QDUUConfPath], stockConf)
				_, hasBinBak := shOK.files[QDUUStockBackupPath]
				_, hasConfBak := shOK.files[QDUUConfStockBackupPath]
				if hasBinBak || hasConfBak {
					sawStockAtUpload = false
				}
				dropAfterUpload = true
				return nil
			},
		}
		sshDropWrap := &failAfterFlagTransport{Transport: shOK, fail: &dropAfterUpload}
		res, err := RestoreStock(ctx, Request{
			Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr7011",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return webOK },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sshDropWrap, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: stockCfgPath,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreFull+RestoreConfigBin failed: %v", err)
		}
		if !sawStockAtUpload {
			t.Fatal("stock UU files were NOT restored BEFORE UploadConfig triggered reboot")
		}
		if !res.Rebooted || !bytes.Equal(shOK.files[QDUUPluginPath], stockBin) || !bytes.Equal(shOK.files[QDUUConfPath], stockConf) {
			t.Fatal("stock UU files were not preserved after post-upload SSH drop")
		}

		// b) UploadConfig rejected: must roll back staged hook & conf so SSH autostart stays intact.
		shFail := newSR7011FakeShell()
		shFail.qduuEnable = "1"
		shFail.files[QDUUPluginPath] = []byte(qduuChainHookScript)
		shFail.files[QDUUConfPath] = []byte(QDUUConfContent)
		shFail.files[QDUUStockBackupPath] = append([]byte(nil), stockBin...)
		shFail.files[QDUUConfStockBackupPath] = append([]byte(nil), stockConf...)
		shFail.files[SSHMetaPath] = stockMeta
		webFail := &hookedUploadWeb{
			fakeWeb: fakeWeb{
				password:   "pw",
				configBlob: syntheticSR7011ConfigBlob(t, "1"),
				deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"},
			},
			onUpload: func() error { return errors.New("router rejected config.bin") },
		}
		if _, err := RestoreStock(ctx, Request{
			Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr7011",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return webFail },
			OpenSSH: func(context.Context, Request) (Transport, error) { return shFail, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: stockCfgPath,
		}, nil); err == nil {
			t.Fatal("expected RestoreFull error when UploadConfig is rejected")
		}
		if !strings.Contains(string(shFail.files[QDUUPluginPath]), QDUUHookChainVersion) {
			t.Fatalf("rejected UploadConfig did not roll back V2 hook: %q", string(shFail.files[QDUUPluginPath]))
		}
		if string(shFail.files[QDUUConfPath]) != QDUUConfContent {
			t.Fatalf("rejected UploadConfig did not roll back ZTEPlus uu.conf: %q", string(shFail.files[QDUUConfPath]))
		}
		if !bytes.Equal(shFail.files[QDUUStockBackupPath], stockBin) || !bytes.Equal(shFail.files[QDUUConfStockBackupPath], stockConf) {
			t.Fatal("rejected UploadConfig did not preserve .zteplus-stock backups on rollback")
		}
	})

	t.Run("newly_opened_telnet_closed_on_stock_uu_conflict", func(t *testing.T) {
		// Stock router (no SSH, Telnet initially closed): SetupSSH unlocks Telnet via Web,
		// detects foreign /Plugin/uuplugin, and must close the newly opened Telnet cleanly.
		sh := newSR7011FakeShell()
		sh.telnet["TS_Enable"] = "0"
		sh.telnet["Lan_Enable"] = "0"
		sh.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		sh.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		web := &hookedUploadWeb{
			fakeWeb: fakeWeb{
				password:   "pw",
				configBlob: syntheticSR7011ConfigBlob(t, "1"),
				deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"},
			},
			onUpload: func() error {
				sh.telnet["TS_Enable"] = "1"
				sh.telnet["Lan_Enable"] = "1"
				return nil
			},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("no ssh") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && sh.telnet["Lan_Enable"] == "1"
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		_, err := SetupSSH(ctx, Request{
			Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011",
		}, deps, SetupSSHOptions{LockUpgrade: true}, nil)
		if !errors.Is(err, ErrStockUUConflict) {
			t.Fatalf("expected ErrStockUUConflict, got %v", err)
		}
		if IsStockUUConflictTelnetLeftOpen(err) {
			t.Fatalf("expected newly opened Telnet to be closed cleanly, got left-open: %v", err)
		}
		if sh.telnet["TS_Enable"] != "0" || sh.telnet["Lan_Enable"] != "0" {
			t.Fatalf("newly opened Telnet was NOT disabled in DB: %+v", sh.telnet)
		}

		// When Telnet remains open after close attempt, IsStockUUConflictTelnetLeftOpen must be true.
		shStuck := newSR7011FakeShell()
		shStuck.telnet["TS_Enable"] = "0"
		shStuck.telnet["Lan_Enable"] = "0"
		shStuck.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		telnetStuckOpen := false
		webStuck := &hookedUploadWeb{
			fakeWeb: fakeWeb{
				password:   "pw",
				configBlob: syntheticSR7011ConfigBlob(t, "1"),
				deviceInfo: WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"},
			},
			onUpload: func() error {
				telnetStuckOpen = true
				return nil
			},
		}
		_, err = SetupSSH(ctx, Request{
			Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011",
		}, Deps{
			NewWeb:     func(Request) WebAPI { return webStuck },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("no ssh") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return shStuck, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetStuckOpen
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}, SetupSSHOptions{LockUpgrade: true}, nil)
		if !errors.Is(err, ErrStockUUConflict) || !IsStockUUConflictTelnetLeftOpen(err) {
			t.Fatalf("expected ErrStockUUConflict with TelnetLeftOpen=true, got %v", err)
		}
	})

	t.Run("interrupted_chain_install_and_v1_hook_self_heal", func(t *testing.T) {
		// a) Interrupted after renaming stock bin to .zteplus-stock, before V2 hook uploaded.
		shInt := newSR7011FakeShell()
		shInt.files[QDUUStockBackupPath] = append([]byte(nil), stockBin...)
		shInt.files[QDUUConfPath] = []byte(QDUUConfContent)
		if err := deployQDUUHookWithOptions(ctx, shInt, "192.168.5.1", false); err != nil {
			t.Fatalf("retry deploy after interrupted backup failed: %v", err)
		}
		if !strings.Contains(string(shInt.files[QDUUPluginPath]), QDUUHookChainVersion) {
			t.Fatalf("retry deploy installed non-V2 hook despite .zteplus-stock: %s", string(shInt.files[QDUUPluginPath]))
		}

		// b) V1 hook present alongside .zteplus-stock must NOT report StockUUChained=true
		// and must upgrade to V2 on repair.
		shV1 := newSR7011FakeShell()
		shV1.files[QDUUPluginPath] = []byte(qduuHookScript)
		shV1.files[QDUUConfPath] = []byte(QDUUConfContent)
		shV1.files[QDUUStockBackupPath] = append([]byte(nil), stockBin...)
		ins := &InspectResult{ProfileID: "sr7011", SupportTier: "full"}
		collectQDUUSSHFacts(ctx, shV1, ins)
		if ins.StockUUChained {
			t.Fatal("V1 hook alongside .zteplus-stock must NOT report StockUUChained=true")
		}
		if len(ins.Warnings) == 0 {
			t.Fatal("expected repair warning for V1 hook alongside .zteplus-stock")
		}
		if err := deployQDUUHookWithOptions(ctx, shV1, "192.168.5.1", false); err != nil {
			t.Fatalf("repair deploy failed to upgrade V1->V2: %v", err)
		}
		if !strings.Contains(string(shV1.files[QDUUPluginPath]), QDUUHookChainVersion) {
			t.Fatalf("repair deploy did not upgrade V1 hook to V2: %s", string(shV1.files[QDUUPluginPath]))
		}
	})

	t.Run("partial_stock_restore_is_retryable_in_both_orders", func(t *testing.T) {
		// a) uu.conf already restored to stock, uuplugin still V2 hook + uuplugin.zteplus-stock present.
		shConfDone := newSR7011FakeShell()
		shConfDone.qduuEnable = "1"
		shConfDone.files[QDUUPluginPath] = []byte(qduuChainHookScript)
		shConfDone.files[QDUUStockBackupPath] = append([]byte(nil), stockBin...)
		shConfDone.files[QDUUConfPath] = append([]byte(nil), stockConf...)
		if err := disableQDUUAutostart(ctx, shConfDone, "1"); err != nil {
			t.Fatalf("retry restore (conf-done) failed: %v", err)
		}
		if !bytes.Equal(shConfDone.files[QDUUPluginPath], stockBin) || !bytes.Equal(shConfDone.files[QDUUConfPath], stockConf) {
			t.Fatal("retry restore (conf-done) did not finish restoring stock bin without touching stock conf")
		}
		if _, ok := shConfDone.files[QDUUStockBackupPath]; ok {
			t.Fatal("retry restore (conf-done) left uuplugin.zteplus-stock behind")
		}

		// b) uuplugin already restored to stock, uu.conf still v99.0.0 + uu.conf.zteplus-stock present.
		shBinDone := newSR7011FakeShell()
		shBinDone.qduuEnable = "1"
		shBinDone.files[QDUUPluginPath] = append([]byte(nil), stockBin...)
		shBinDone.files[QDUUConfPath] = []byte(QDUUConfContent)
		shBinDone.files[QDUUConfStockBackupPath] = append([]byte(nil), stockConf...)
		if err := disableQDUUAutostart(ctx, shBinDone, "1"); err != nil {
			t.Fatalf("retry restore (bin-done) failed: %v", err)
		}
		if !bytes.Equal(shBinDone.files[QDUUPluginPath], stockBin) || !bytes.Equal(shBinDone.files[QDUUConfPath], stockConf) {
			t.Fatal("retry restore (bin-done) did not finish restoring stock conf without touching stock bin")
		}
		if _, ok := shBinDone.files[QDUUConfStockBackupPath]; ok {
			t.Fatal("retry restore (bin-done) left uu.conf.zteplus-stock behind")
		}
	})
}

type hookedUploadWeb struct {
	fakeWeb
	onUpload func() error
}

func (w *hookedUploadWeb) UploadConfig(ctx context.Context, blob []byte) error {
	if w.onUpload != nil {
		if err := w.onUpload(); err != nil {
			return err
		}
	}
	return w.fakeWeb.UploadConfig(ctx, blob)
}

type failAfterFlagTransport struct {
	Transport
	fail *bool
}

func (f *failAfterFlagTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if *f.fail {
		return "", "", -1, errors.New("connection reset by peer (router rebooting)")
	}
	return f.Transport.Run(ctx, cmd)
}

type closeGuardTransport struct {
	Transport
	closed *bool
}

func (c *closeGuardTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if *c.closed {
		return "", "", -1, errors.New("use of closed network connection")
	}
	return c.Transport.Run(ctx, cmd)
}

func (c *closeGuardTransport) Close() error {
	*c.closed = true
	return c.Transport.Close()
}
