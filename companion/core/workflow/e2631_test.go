package workflow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func syntheticE2631ConfigBlob(t *testing.T, telnetOpen bool) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("e2631")
	if !ok {
		t.Fatal("e2631 profile missing")
	}
	en := "0"
	pwd := ""
	if telnetOpen {
		en = "1"
		pwd = "SynE2631Pass"
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
<Row No="0">
<DM name="HostName" val="ZTE:00:00:00:00:00:00"/>
<DM name="ModelName" val="ZXHN E2631"/>
</Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
<Row No="0">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="` + en + `"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="` + en + `"/>
<DM name="Lan_Enable" val="` + en + `"/>
<DM name="Wan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val="` + pwd + `"/>
</Row>
</Tbl>
<Tbl name="TimeUpgrade" RowCount="1">
<Row No="0">
<DM name="TimerSwitch" val="1"/>
</Row>
</Tbl>
<Tbl name="Upgrade" RowCount="1">
<Row No="0">
<DM name="UpgradeUserCfgEn" val="0"/>
</Row>
</Tbl>
<Tbl name="CloudServer" RowCount="1">
<Row No="0">
<DM name="AutoUpgrade" val="0"/>
<DM name="ScheduledUpgrade" val="1"/>
</Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic E2631 config: %v", err)
	}
	return blob
}

// liteFakeShell simulates a ZXHN E2631 BusyBox v1.17.2 environment with NO
// base64 and NO sha256sum, tracking files, QDCfg, upgrade switches, and /status
// free space completely offline.
type liteFakeShell struct {
	mu                sync.Mutex
	seen              []string
	files             map[string][]byte
	statusFreeKB      int64
	firmware          string
	boardType         string
	badBlocks         int
	qdCfg             map[string]string
	switches          map[string]string
	hasBase64         bool
	failCurl          bool
	md5Override       map[string]string
	elfHeaderOverride string
	residueOverride   string
	failResidue       bool
}

func newLiteFakeShell(statusFreeKB int64) *liteFakeShell {
	return &liteFakeShell{
		files:        map[string][]byte{},
		statusFreeKB: statusFreeKB,
		firmware:     "V1.0.0.7B6.8000",
		boardType:    "type : E1630\ncpuname : ZX279128R",
		badBlocks:    0,
		qdCfg: map[string]string{
			"OwdptsplugindEnable": "0",
			"QdUUplugindEnable":   "1",
		},
		switches: map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "1",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		},
		md5Override: map[string]string{},
	}
}

func (s *liteFakeShell) User() string               { return "Z500_w9bZ" }
func (s *liteFakeShell) HostKeyFingerprint() string { return "SHA256:fakeLiteHostKey" }
func (s *liteFakeShell) Close() error               { return nil }

func (s *liteFakeShell) UploadBytes(_ context.Context, remotePath string, data []byte, _ uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (s *liteFakeShell) DownloadBytes(_ context.Context, remotePath string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.files[remotePath]
	if !ok {
		return nil, errors.New("file not found: " + remotePath)
	}
	return append([]byte(nil), b...), nil
}

func decodePrintfFormat(fmtStr string) []byte {
	var out []byte
	for i := 0; i < len(fmtStr); i++ {
		if fmtStr[i] == '%' && i+1 < len(fmtStr) && fmtStr[i+1] == '%' {
			out = append(out, '%')
			i++
			continue
		}
		if fmtStr[i] == '\\' && i+3 < len(fmtStr) &&
			fmtStr[i+1] >= '0' && fmtStr[i+1] <= '7' &&
			fmtStr[i+2] >= '0' && fmtStr[i+2] <= '7' &&
			fmtStr[i+3] >= '0' && fmtStr[i+3] <= '7' {
			val, _ := strconv.ParseUint(fmtStr[i+1:i+4], 8, 8)
			out = append(out, byte(val))
			i += 3
			continue
		}
		out = append(out, fmtStr[i])
	}
	return out
}

func (s *liteFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, cmd)
	if cmd == postRebootFlashReadyCmd {
		return "/status rw\nNEED_BIN\n/owdptsplugin/bin rw\nREADY\n", "", 0, nil
	}

	switch {
	case strings.HasPrefix(cmd, "cd "+LiteDir+" && umask 077 && mkdir -p .previous/bin"):
		s.files[litePendingPath] = []byte("1")
		_, tail, _ := strings.Cut(cmd, "for f in ")
		fields, _, _ := strings.Cut(tail, "; do")
		for _, file := range strings.Fields(fields) {
			src, prev := LiteDir+"/"+file, LiteDir+"/.previous/"+file
			if data, ok := s.files[src]; ok {
				s.files[prev] = data
				delete(s.files, src)
			} else {
				s.files[prev+".absent"] = nil
			}
		}
		return "", "", 0, nil
	case cmd == liteUndoCmd:
		for _, file := range strings.Fields(liteUpgradeFiles) {
			dst, prev := LiteDir+"/"+file, LiteDir+"/.previous/"+file
			if data, ok := s.files[prev]; ok {
				s.files[dst] = data
				delete(s.files, prev)
			} else if _, ok := s.files[prev+".absent"]; ok {
				delete(s.files, dst)
				delete(s.files, prev+".absent")
			}
		}
		delete(s.files, litePendingPath)
		return "", "", 0, nil
	case cmd == liteCommitCmd:
		delete(s.files, litePendingPath)
		return "", "", 0, nil
	case strings.Contains(cmd, "nat_dns="):
		if s.failResidue {
			return "nat_dns=ERR\n", "", 1, nil
		}
		if s.residueOverride != "" {
			return s.residueOverride, "", 0, nil
		}
		return "nat_dns=0\nnat_proxy=0\nfilter_guard=0\nfilter_proxy=0\nfilter_paused=0\nip6_dns6=0\nip6_paused=0\nbin_dir=0\nrun_bin=0\n", "", 0, nil
	case strings.Contains(cmd, "xzcat ") && strings.Contains(cmd, "hexdump -n 20"):
		if s.elfHeaderOverride != "" {
			return s.elfHeaderOverride + "\n", "", 0, nil
		}
		return "7f454c4601010100000000000000000002002800\n", "", 0, nil
	case strings.Contains(cmd, "__ZTEPLUS_ENOENT__"):
		idx := strings.Index(cmd, "if [ ! -e '") + len("if [ ! -e '")
		end := strings.Index(cmd[idx:], "'")
		p := cmd[idx : idx+end]
		if _, ok := s.files[p]; !ok {
			return "__ZTEPLUS_ENOENT__\n", "", 0, nil
		}
		return "__ZTEPLUS_OK__\n", "", 0, nil
	case strings.HasPrefix(cmd, "hexdump -v -e '1/1 \"%02x\"' '"):
		p := strings.TrimSuffix(strings.TrimPrefix(cmd, "hexdump -v -e '1/1 \"%02x\"' '"), "'")
		data, ok := s.files[p]
		if !ok {
			return "", "no such file", 1, nil
		}
		return hex.EncodeToString(data) + "\n", "", 0, nil
	case strings.Contains(cmd, "command -v base64"):
		if s.hasBase64 {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
		return s.firmware + "\n", "", 0, nil
	case strings.Contains(cmd, "cat /proc/capability/boardtype"):
		return s.boardType + "\n", "", 0, nil
	case strings.Contains(cmd, "/sys/class/mtd/mtd*/bad_blocks"):
		return fmt.Sprintf("%d 8\n", s.badBlocks), "", 0, nil
	case strings.Contains(cmd, "df -k '/status'"):
		return fmt.Sprintf("Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/mtdblock9 10240 %d %d 40%% /status\n",
			10240-s.statusFreeKB, s.statusFreeKB), "", 0, nil
	case strings.HasPrefix(cmd, "curl -sS --connect-timeout 3 --max-time 8 -o "):
		if s.failCurl {
			return "", "curl failed", 7, nil
		}
		rest := strings.TrimPrefix(cmd, "curl -sS --connect-timeout 3 --max-time 8 -o '")
		idx := strings.Index(rest, "' '")
		if idx < 0 {
			return "", "bad curl cmd", 1, nil
		}
		dst := rest[:idx]
		rawURL := strings.TrimSuffix(rest[idx+3:], "'")
		resp, err := http.Get(rawURL)
		if err != nil {
			return "", err.Error(), 7, nil
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(resp.Body); err != nil {
			return "", err.Error(), 1, nil
		}
		s.files[dst] = buf.Bytes()
		return "", "", 0, nil
	case strings.HasPrefix(cmd, ": > '") && strings.HasSuffix(cmd, "'"):
		p := strings.TrimSuffix(strings.TrimPrefix(cmd, ": > '"), "'")
		s.files[p] = nil
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "printf '") && strings.Contains(cmd, "' >> '"):
		rest := strings.TrimPrefix(cmd, "printf '")
		idx := strings.Index(rest, "' >> '")
		fmtStr := rest[:idx]
		dst := strings.TrimSuffix(rest[idx+len("' >> '"):], "'")
		s.files[dst] = append(s.files[dst], decodePrintfFormat(fmtStr)...)
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "md5sum '"):
		p := strings.TrimPrefix(cmd, "md5sum '")
		p = strings.TrimSuffix(p, "' 2>/dev/null")
		if ov, ok := s.md5Override[p]; ok {
			return ov + "  " + p + "\n", "", 0, nil
		}
		data, ok := s.files[p]
		if !ok {
			return "", "no such file", 1, nil
		}
		return liteMD5Hex(data) + "  " + p + "\n", "", 0, nil
	case strings.HasPrefix(cmd, "mv -f '"):
		rest := strings.TrimPrefix(cmd, "mv -f '")
		idx := strings.Index(rest, "' '")
		src := rest[:idx]
		dst := strings.TrimSuffix(rest[idx+3:], "'")
		if data, ok := s.files[src]; ok {
			s.files[dst] = data
			delete(s.files, src)
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "rm -f "):
		for _, tok := range strings.Fields(strings.TrimPrefix(cmd, "rm -f ")) {
			delete(s.files, strings.Trim(tok, "'"))
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "rm -rf "):
		for _, tok := range strings.Fields(strings.TrimPrefix(cmd, "rm -rf ")) {
			if tok == "&&" || tok == "sync" {
				break
			}
			prefix := strings.Trim(tok, "'")
			delete(s.files, prefix)
			for k := range s.files {
				if strings.HasPrefix(k, prefix+"/") {
					delete(s.files, k)
				}
			}
		}
		return "", "", 0, nil
	case (strings.Contains(cmd, "test -f ") || strings.Contains(cmd, "test -e ")) && strings.Contains(cmd, "echo yes || echo no"):
		marker := "test -f "
		if strings.Contains(cmd, "test -e ") {
			marker = "test -e "
		}
		idx := strings.Index(cmd, marker) + len(marker)
		end := strings.Index(cmd[idx:], " &&")
		p := strings.Trim(strings.TrimSpace(cmd[idx:idx+end]), "'")
		if _, ok := s.files[p]; ok {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "test -d ") && strings.Contains(cmd, "echo yes || echo no"):
		idx := strings.Index(cmd, "test -d ") + len("test -d ")
		end := strings.Index(cmd[idx:], " &&")
		dir := strings.Trim(strings.TrimSpace(cmd[idx:idx+end]), "'")
		for k := range s.files {
			if strings.HasPrefix(k, dir+"/") {
				return "yes\n", "", 0, nil
			}
		}
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "if [ -s ") && strings.Contains(cmd, "echo exists"):
		idx := strings.Index(cmd, "if [ -s ") + len("if [ -s ")
		end := strings.Index(cmd[idx:], " ]")
		p := strings.Trim(strings.TrimSpace(cmd[idx:idx+end]), "'")
		if data, ok := s.files[p]; ok {
			if len(data) > 0 {
				return "exists\n", "", 0, nil
			}
			return "empty\n", "", 0, nil
		}
		return "absent\n", "", 0, nil
	case strings.Contains(cmd, "test -s ") && strings.Contains(cmd, "echo ready || echo missing"):
		if len(s.files[liteDropbearXZPath]) > 0 && len(s.files[liteSSHStartPath]) > 0 && len(s.files[LiteHookDir+"/start.sh"]) > 0 &&
			(!strings.Contains(cmd, "sync_dev_nodes") || strings.Contains(string(s.files[liteSSHStartPath]), "sync_dev_nodes")) {
			return "ready\n", "", 0, nil
		}
		return "missing\n", "", 0, nil
	case strings.HasPrefix(cmd, "wc -c < '"):
		rest := strings.TrimPrefix(cmd, "wc -c < '")
		idx := strings.Index(rest, "'")
		if idx < 0 {
			return "0\n", "", 0, nil
		}
		p := rest[:idx]
		return fmt.Sprintf("%d\n", len(s.files[p])), "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p QDCfg"):
		return fmt.Sprintf("<Tbl name=\"QDCfg\" RowCount=\"1\"><Row No=\"0\"><DM name=\"OwdptsplugindEnable\" val=\"%s\"/><DM name=\"QdUUplugindEnable\" val=\"%s\"/></Row></Tbl>\n",
			s.qdCfg["OwdptsplugindEnable"], s.qdCfg["QdUUplugindEnable"]), "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set QDCfg 0 "):
		for _, field := range []string{"OwdptsplugindEnable", "QdUUplugindEnable"} {
			marker := "sendcmd 1 DB set QDCfg 0 " + field + " "
			if idx := strings.Index(cmd, marker); idx >= 0 {
				val := strings.Fields(cmd[idx+len(marker):])[0]
				s.qdCfg[field] = val
			}
		}
		return "", "", 0, nil
	case isSwitchRead(cmd):
		return fakeSwitchTable(cmd, s.switches), "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB set "):
		parts := strings.Fields(cmd)
		if len(parts) >= 7 {
			s.switches[parts[4]+"."+parts[6]] = parts[7]
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "ps 2>/dev/null | grep -E 'zteplus-lite|dropbear'"):
		return "1234 root /tmp/zteplus-lite/bin/dropbear\n1235 root /tmp/zteplus-lite/bin/zteplus-lite\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func makeLoopbackHTTPPullHook(t *testing.T) func(string, []byte) (string, func(), error) {
	t.Helper()
	return func(_ string, data []byte) (string, func(), error) {
		payload := append([]byte(nil), data...)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(payload)
		}))
		return ts.URL + "/payload", ts.Close, nil
	}
}

func TestEmbeddedDropbearARM5XZ(t *testing.T) {
	data, err := EmbeddedDropbearARM5XZ()
	if err != nil {
		t.Fatalf("EmbeddedDropbearARM5XZ: %v", err)
	}
	if len(data) < 50*1024 || !isValidXZ(data) {
		t.Fatalf("unexpected dropbear-arm5.xz asset: len=%d validXZ=%v", len(data), isValidXZ(data))
	}
	if len(data) < 12 || data[7] != 0x01 {
		t.Fatalf("dropbear-arm5.xz must use XZ CRC32 (byte 7=0x01), got %02x", data[7])
	}
	const wantSHA256 = "9e3a83e352f828fafd0b01bfbb4f5ab6dedda38fb17ff83decffc48b25ca7559"
	if got := AssetDigest(data); got != wantSHA256 {
		t.Fatalf("dropbear-arm5.xz sha256 = %s, want %s", got, wantSHA256)
	}
}

func TestUploadFileLiteHTTPPullAndPrintfFallback(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	binaryPayload := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, '\n', '\r', '\'', '"', '%', '\\', '$', '`', ' ', ';', '&', '|', 0xff, 0x01}
	binaryPayload = append(binaryPayload, bytes.Repeat([]byte("ARM5_LITE_BINARY_DATA_12345%s'\"\\"), 16)...)

	t.Run("http_pull_fast_path", func(t *testing.T) {
		liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
		sh := newLiteFakeShell(8192)
		if err := uploadFileLite(context.Background(), sh, "127.0.0.1", "/status/zteplus-lite/ssh/dropbear.xz", binaryPayload, 0o644); err != nil {
			t.Fatalf("uploadFileLite http pull: %v", err)
		}
		if !bytes.Equal(sh.files["/status/zteplus-lite/ssh/dropbear.xz"], binaryPayload) {
			t.Fatal("http pull stored mismatched bytes")
		}
		if !containsSubstring(sh.seen, "curl -sS --connect-timeout 3 --max-time 8") {
			t.Fatalf("expected curl pull command, got %v", sh.seen)
		}
	})

	t.Run("printf_octal_fallback_when_curl_fails", func(t *testing.T) {
		liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
		sh := newLiteFakeShell(8192)
		sh.failCurl = true
		for _, ch := range formatLitePrintfChunks(binaryPayload) {
			if len(ch) > liteMaxEscChunkBytes {
				t.Fatalf("printf chunk exceeded safe telnetd budget: %d > %d", len(ch), liteMaxEscChunkBytes)
			}
		}
		if err := uploadFileLite(context.Background(), sh, "127.0.0.1", "/status/zteplus-lite/ssh/dropbear.xz", binaryPayload, 0o644); err != nil {
			t.Fatalf("uploadFileLite printf fallback: %v", err)
		}
		if !bytes.Equal(sh.files["/status/zteplus-lite/ssh/dropbear.xz"], binaryPayload) {
			t.Fatal("printf fallback stored mismatched bytes")
		}
		if !containsSubstring(sh.seen, "printf '") {
			t.Fatalf("expected printf fallback commands, got %v", sh.seen)
		}
	})

	t.Run("md5_mismatch_aborts_and_cleans_tmp", func(t *testing.T) {
		liteEphemeralServerHook = func(string, []byte) (string, func(), error) {
			return "", nil, errors.New("no local http")
		}
		sh := newLiteFakeShell(8192)
		sh.md5Override["/status/zteplus-lite/ssh/bad.xz.tmp"] = strings.Repeat("0", 32)
		err := uploadFileLite(context.Background(), sh, "127.0.0.1", "/status/zteplus-lite/ssh/bad.xz", binaryPayload, 0o644)
		if err == nil || !strings.Contains(err.Error(), "MD5") {
			t.Fatalf("expected MD5 mismatch error, got %v", err)
		}
		if _, ok := sh.files["/status/zteplus-lite/ssh/bad.xz"]; ok {
			t.Fatal("mismatched file was renamed into place")
		}
	})
}

func TestE2631LiteBetaFullLifecycle(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	cleanBlob := syntheticE2631ConfigBlob(t, false)
	workDir := t.TempDir()
	sh := newLiteFakeShell(6 * 1024) // 6 MiB free on /status
	sshReady := false

	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{
			Model:    "ZXHN E2631",
			Firmware: "V1.0.0.7B6.8000",
			Hardware: "V1.0.0",
		},
	}
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) {
			if !sshReady {
				return nil, errors.New("ssh not ready")
			}
			return sh, nil
		},
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			return sh, nil
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			if port == ConsolePort {
				_, ok := sh.files[LiteBinaryXZ]
				return ok
			}
			return false
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	// 1. Inspect auto-detects e2631 with SupportTier="lite_beta" and emits Beta notice.
	insp, err := Inspect(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
	}, deps, nil)
	if err != nil {
		t.Fatalf("Inspect(e2631): %v", err)
	}
	if insp.ProfileID != "e2631" || insp.SupportTier != "lite_beta" {
		t.Fatalf("Inspect(e2631) = (profile=%q tier=%q), want (e2631, lite_beta)", insp.ProfileID, insp.SupportTier)
	}
	if !containsSubstring(insp.Warnings, "Beta 轻量增强模式") {
		t.Fatalf("expected lite_beta notice in warnings, got %v", insp.Warnings)
	}

	// 2. SetupSSH deploys static ARMv5 dropbear.xz + 3 hook files, verifies SSH BEFORE
	// enabling QDCfg.OwdptsplugindEnable=1, locking 4 switches, and closing Telnet.
	origOpenSSH := deps.OpenSSH
	deps.OpenSSH = func(ctx context.Context, r Request) (Transport, error) {
		if len(sh.files[liteDropbearXZPath]) > 0 && len(sh.files[LiteHookDir+"/start.sh"]) > 0 &&
			containsSubstring(sh.seen, "/bin/sh "+liteSSHStartPath) {
			sshReady = true
			return sh, nil
		}
		return origOpenSSH(ctx, r)
	}
	sshRes, err := SetupSSH(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "auto",
	}, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(e2631 lite): %v", err)
	}
	if !sshRes.Verified || !sshRes.TelnetClosed || len(sshRes.UpgradeSwitches) != 4 {
		t.Fatalf("unexpected Lite SetupSSH result: %+v", sshRes)
	}
	if string(sh.files[LiteHookDir+"/bin/.version"]) != "99.0.0\n" {
		t.Fatalf("hook .version = %q, want 99.0.0\\n", sh.files[LiteHookDir+"/bin/.version"])
	}
	if sh.qdCfg["OwdptsplugindEnable"] != "1" {
		t.Fatalf("OwdptsplugindEnable = %q, want 1", sh.qdCfg["OwdptsplugindEnable"])
	}
	if _, ok := sh.files[LiteMetaPath]; !ok {
		t.Fatal("companion-meta.json not written under /status/zteplus-lite/ssh/")
	}

	// 3. InstallZTEPlus installs ZTEPlus-Lite (Beta) without needing extra runtime binaries,
	// using a signed Ed25519 manifest with "zteplus-lite".
	liteXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("LITE-DAEMON"), 200)...)
	liteSHA := AssetDigest(liteXZ)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := releaseManifest{
		Version:     "0.1.0-beta",
		Build:       "0.1.0-beta+test",
		PublishedAt: "2026-12-20T00:00:00Z",
		URL:         "https://example.invalid/zteplus.xz",
		SHA256:      strings.Repeat("a", 64),
		Size:        1234,
		Files: []releaseEntry{
			{Name: "zteplus-lite-arm5.xz", Kind: "zteplus-lite", URL: "https://example.invalid/zteplus-lite-arm5.xz", SHA256: liteSHA},
		},
	}
	payload, err := manifest.canonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	manifest.ManifestSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	deps.DownloadArtifact = func(_ context.Context, url, want string) ([]byte, error) {
		switch {
		case strings.Contains(url, "manifest.json"):
			return manifestBytes, nil
		case strings.Contains(url, "zteplus-lite-arm5.xz"):
			if !strings.EqualFold(want, liteSHA) {
				return nil, fmt.Errorf("unexpected sha pin %q", want)
			}
			return liteXZ, nil
		default:
			return nil, fmt.Errorf("unexpected download URL: %s", url)
		}
	}

	instRes, err := InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "e2631",
		SSHKeyPath:  sshRes.KeyPath,
	}, deps, InstallOptions{
		ManifestURL:       "https://example.invalid/manifest.json",
		ReleasePublicKeys: []string{base64.StdEncoding.EncodeToString(pub)},
		SetupSSHIfNeeded:  false,
	}, nil)
	if err != nil {
		t.Fatalf("InstallZTEPlus(e2631 lite): %v", err)
	}
	if !instRes.Installed || instRes.Version != "0.1.0-beta" {
		t.Fatalf("unexpected Lite InstallResult: %+v", instRes)
	}
	// Verify config.json matches src/zteplus/cmd/zteplus-lite/config.go schema.
	var cfg map[string]any
	if err := json.Unmarshal(sh.files[LiteConfigPath], &cfg); err != nil {
		t.Fatalf("invalid lite config.json: %v", err)
	}
	for _, key := range []string{"listen_http", "listen_dns", "dns_hijack", "ipv6_dns_guard", "upstream_preset", "adblock_enabled", "max_rules", "hosts", "whitelist", "blacklist"} {
		if _, ok := cfg[key]; !ok {
			t.Fatalf("lite config.json missing key %q: %v", key, cfg)
		}
	}
	if _, ok := sh.files[LiteCAGZPath]; !ok {
		t.Fatal("ca-certificates.crt.gz missing")
	}
	if _, ok := sh.files[LiteAdsGZPath]; !ok {
		t.Fatal("ads.txt.gz missing")
	}
	if _, ok := sh.files[LiteRecordPath]; !ok {
		t.Fatal("install-record.json missing")
	}

	// 4. Inspect over SSH collects /status free space, ZTEPlus.Installed, and QDCfg facts.
	inspSSH, err := Inspect(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		SSHKeyPath:  sshRes.KeyPath,
	}, deps, nil)
	if err != nil {
		t.Fatalf("Inspect(e2631 over SSH): %v", err)
	}
	if inspSSH.SupportTier != "lite_beta" || !inspSSH.ZTEPlus.Installed || inspSSH.PluginFree != 6*1024*1024 {
		t.Fatalf("unexpected SSH Inspect(e2631): tier=%q installed=%v free=%d", inspSSH.SupportTier, inspSSH.ZTEPlus.Installed, inspSSH.PluginFree)
	}

	// 5. Simulate user pausing UU inside zteplus-lite UI; RestoreStandard keeps SSH & hook.
	sh.qdCfg["QdUUplugindEnable"] = "0"
	stdRes, err := RestoreStock(context.Background(), Request{
		Host:       "192.168.6.1",
		WorkDir:    workDir,
		ProfileID:  "e2631",
		SSHKeyPath: sshRes.KeyPath,
	}, deps, RestoreOptions{Tier: RestoreStandard}, nil)
	if err != nil {
		t.Fatalf("RestoreStock(e2631 standard): %v", err)
	}
	if !stdRes.SSHKept {
		t.Fatal("RestoreStandard must keep SSH")
	}
	if _, ok := sh.files[LiteBinaryXZ]; ok {
		t.Fatal("RestoreStandard left zteplus-lite.xz behind")
	}
	if _, ok := sh.files[liteDropbearXZPath]; !ok {
		t.Fatal("RestoreStandard deleted dropbear.xz")
	}
	if _, ok := sh.files[LiteHookDir+"/start.sh"]; !ok {
		t.Fatal("RestoreStandard deleted owdpts hook")
	}

	// 6. RestoreFull cleans everything, restores 4 upgrade switches + QdUUplugindEnable=1,
	// sets OwdptsplugindEnable=0, removes /owdptsplugin/bin/owdpts & /status/zteplus-lite,
	// never touches /UUPlugin/.
	sh.files["/UUPlugin/stock.bin"] = []byte("stock-uu")
	fullRes, err := RestoreStock(context.Background(), Request{
		Host:       "192.168.6.1",
		WorkDir:    workDir,
		ProfileID:  "e2631",
		SSHKeyPath: sshRes.KeyPath,
	}, deps, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, nil)
	if err != nil {
		t.Fatalf("RestoreStock(e2631 full): %v", err)
	}
	if fullRes.SSHKept || !fullRes.TelnetClosed || len(fullRes.RestoredSwitches) != 4 {
		t.Fatalf("unexpected RestoreFull result: %+v", fullRes)
	}
	if sh.qdCfg["OwdptsplugindEnable"] != "0" || sh.qdCfg["QdUUplugindEnable"] != "1" {
		t.Fatalf("unexpected QDCfg after full restore: %+v", sh.qdCfg)
	}
	if _, ok := sh.files["/UUPlugin/stock.bin"]; !ok {
		t.Fatal("RestoreFull touched stock /UUPlugin/ file!")
	}
	for path := range sh.files {
		if strings.HasPrefix(path, LiteDir) || strings.HasPrefix(path, LiteHookDir) {
			t.Fatalf("RestoreFull left residue file %s", path)
		}
	}
}

func TestE2631LiteFlashFloorAbortsBeforeWrites(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	cleanBlob := syntheticE2631ConfigBlob(t, false)
	workDir := t.TempDir()
	// 2.6 MiB free on /status — above 2.5 MiB bare, but below 2.5 MiB + SSH/Lite peak!
	sh := newLiteFakeShell(2660)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	deps := Deps{
		NewWeb:     func(Request) WebAPI { return web },
		OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:      func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:      func(context.Context, time.Duration) error { return nil },
	}

	_, err := SetupSSH(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "e2631",
	}, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("SetupSSH with tight /status = %v, want ErrFlashFloor", err)
	}
	if len(sh.files) != 0 {
		t.Fatalf("SetupSSH wrote files despite ErrFlashFloor: %v", sh.files)
	}

	litePath := filepath.Join(t.TempDir(), "zteplus-lite-arm5.xz")
	liteXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("L"), 1024)...)
	if wErr := os.WriteFile(litePath, liteXZ, 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	_, err = InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "e2631",
	}, deps, InstallOptions{
		ZteplusXZPath:    litePath,
		SetupSSHIfNeeded: true,
	}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("InstallZTEPlus with tight /status = %v, want ErrFlashFloor", err)
	}
	if len(sh.files) != 0 {
		t.Fatalf("InstallZTEPlus wrote files despite ErrFlashFloor: %v", sh.files)
	}
}

func TestE2631WebOnlyRestoreWaitForRebootAndVerifyTelnet(t *testing.T) {
	cleanBlob := syntheticE2631ConfigBlob(t, false)
	workDir := t.TempDir()
	baseDeps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{
				password:   "test-pw",
				configBlob: cleanBlob,
				deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
			}
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	bk, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
	}, baseDeps, nil)
	if err != nil {
		t.Fatalf("BackupStock(e2631): %v", err)
	}

	t.Run("wait_for_reboot_timeout_sets_partial_and_warns", func(t *testing.T) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
			rebootErr:  errors.New("timeout waiting for router"),
		}
		var events []Event
		res, err := RestoreStock(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     workDir,
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    bk.ConfigPath,
		}, func(ev Event) { events = append(events, ev) })
		if err != nil {
			t.Fatalf("RestoreStock timeout: %v", err)
		}
		if !res.Partial || res.Rebooted {
			t.Fatalf("expected Partial=true Rebooted=false, got %+v", res)
		}
		if !containsSubstring(res.Warnings, "等待路由器重启超时") {
			t.Fatalf("expected reboot timeout warning, got %v", res.Warnings)
		}
		if len(events) == 0 {
			t.Fatal("expected progress events")
		}
		last := events[len(events)-1]
		if last.Step != StepDone || last.Level != LevelWarn {
			t.Fatalf("expected StepDone with LevelWarn, got %+v", last)
		}
	})

	t.Run("telnet_still_open_uses_retry_verify_and_sets_partial", func(t *testing.T) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		probeCalls := 0
		var events []Event
		res, err := RestoreStock(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     workDir,
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				if port == TelnetPort {
					probeCalls++
					return probeCalls < 3
				}
				return false
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    bk.ConfigPath,
		}, func(ev Event) { events = append(events, ev) })
		if err != nil {
			t.Fatalf("RestoreStock retry probe: %v", err)
		}
		if probeCalls != 3 || !res.TelnetClosed || !res.Rebooted || res.Partial {
			t.Fatalf("expected 3 retry probes closing Telnet cleanly, got calls=%d res=%+v", probeCalls, res)
		}
		last := events[len(events)-1]
		if last.Step != StepDone || last.Level != LevelDone {
			t.Fatalf("expected StepDone LevelDone when Telnet closed on retry, got %+v", last)
		}
	})
}

func TestE2631AndTier1PlanRestore(t *testing.T) {
	// Lite Beta plans support both RestoreStandard and RestoreFull cleanly.
	for _, tc := range []struct {
		ins        *InspectResult
		wantReboot bool
	}{
		{
			ins:        &InspectResult{SSH: SSHSection{Authenticated: true}, ZTEPlus: PluginFact{Installed: true}, SupportTier: "lite_beta", ProfileID: "e2631"},
			wantReboot: false,
		},
		{
			ins:        &InspectResult{WebOK: true, ProfileID: "e2631", ZTEPlus: PluginFact{Installed: true}},
			wantReboot: true, // SSH unavailable + Telnet closed -> telnet_reboot
		},
		{
			ins:        &InspectResult{WebOK: true, Model: "ZXHN E2631", ZTEPlus: PluginFact{Installed: true}, Telnet: TelnetFact{Enabled: true}},
			wantReboot: false, // existing open Telnet -> telnet_existing
		},
	} {
		pStd := PlanRestore(tc.ins, RestoreOptions{Tier: RestoreStandard, AllowTelnetFallback: true}, true)
		if pStd.AlreadyClean || pStd.WillReboot != tc.wantReboot || pStd.Steps[0].Key != "zteplus_lite" {
			t.Fatalf("unexpected lite_beta standard plan for %+v: %+v", tc.ins, pStd)
		}
		pFull := PlanRestore(tc.ins, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true)
		if pFull.AlreadyClean || len(pFull.Steps) < 4 {
			t.Fatalf("unexpected lite_beta full plan for %+v: %+v", tc.ins, pFull)
		}
	}

	// Direct-Web config.bin restore when SSH is unavailable on lite_beta.
	pWeb := PlanRestore(&InspectResult{WebOK: true, SupportTier: "lite_beta", ProfileID: "e2631"}, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    "/tmp/e2631-stock.bin",
	}, true)
	if pWeb.Channel != "web" || !pWeb.WillReboot || len(pWeb.Steps) != 3 {
		t.Fatalf("unexpected lite_beta web-only restore plan: %+v", pWeb)
	}

	// Strict non-lite tier1_config plans stay fail-closed.
	tier1Ins := &InspectResult{WebOK: true, SupportTier: "tier1_config"}
	pBlocked := PlanRestore(tier1Ins, RestoreOptions{Tier: RestoreStandard, AllowTelnetFallback: true}, true)
	if pBlocked.AlreadyClean || pBlocked.Channel != "none" || pBlocked.Steps[0].Key != "tier1_unsupported" {
		t.Fatalf("strict tier1_config plan broken: %+v", pBlocked)
	}
}

func TestE2631StockTuningPinnedFailsClosed(t *testing.T) {
	sshCalled := false
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) {
			sshCalled = true
			return nil, errors.New("should not dial SSH")
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "e2631",
	}

	if _, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("AuthorizeStockTuning(e2631): err=%v, want ErrPluginPlatformUnsupported", err)
	}
	if _, err := RollbackStockTuning(context.Background(), req, deps, RollbackStockTuningOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("RollbackStockTuning(e2631): err=%v, want ErrPluginPlatformUnsupported", err)
	}
	if sshCalled {
		t.Fatal("stock tuning must fail closed before dialing SSH on pinned e2631")
	}
}

func TestSetTelnetAutoModeUsesBackupProfile(t *testing.T) {
	cleanBlob := syntheticE2631ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}

	res, err := SetTelnet(context.Background(), Request{
		Host:           "192.168.6.1",
		WebPassword:    "test-pw",
		TelnetPassword: "SynE2631Pass",
		WorkDir:        t.TempDir(),
		ProfileID:      "auto",
	}, deps, true, nil)
	if err != nil {
		t.Fatalf("SetTelnet(auto e2631): %v", err)
	}
	if res.Path != "config.bin" || !res.Rebooted || len(web.uploaded) != 1 {
		t.Fatalf("unexpected SetTelnet result: %+v uploaded=%d", res, len(web.uploaded))
	}
	c, decErr := ztecfg.DecodeAuto(web.uploaded[0])
	if decErr != nil || c.Key != "E2631Key13515211" {
		t.Fatalf("uploaded blob decode = (%v, %q), want E2631Key13515211", decErr, c.Key)
	}
}

func TestRestoreStockAutoProfileOnE2631SSH(t *testing.T) {
	seedLiteInstall := func(sh *liteFakeShell) {
		sh.files[LiteBinaryXZ] = []byte("lite-bin")
		sh.files[liteDropbearXZPath] = []byte("dropbear")
		sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n")
		meta, _ := json.Marshal(liteCompanionMeta{
			SchemaVersion:    1,
			OriginalUUEnable: "1",
			OriginalSwitches: map[string]string{
				"CloudServer.AutoUpgrade":      "1",
				"CloudServer.ScheduledUpgrade": "1",
				"TimeUpgrade.TimerSwitch":      "1",
				"Upgrade.UpgradeUserCfgEn":     "1",
			},
		})
		sh.files[LiteMetaPath] = meta
	}

	for _, tc := range []struct {
		name      string
		profileID string
		tier      RestoreTier
		confirm   bool
		wantSSH   bool
		keepSSH   bool
	}{
		{name: "empty_profile_standard", profileID: "", tier: RestoreStandard, wantSSH: true},
		{name: "auto_profile_standard", profileID: "auto", tier: RestoreStandard, wantSSH: true},
		{name: "full_keep_ssh", profileID: "auto", tier: RestoreFull, confirm: true, wantSSH: true, keepSSH: true},
		{name: "empty_profile_full", profileID: "", tier: RestoreFull, confirm: true, wantSSH: false},
		{name: "auto_profile_full", profileID: "auto", tier: RestoreFull, confirm: true, wantSSH: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := newLiteFakeShell(6 * 1024)
			seedLiteInstall(sh)
			for _, path := range liteResidualFiles {
				sh.files[path] = []byte("fixture")
			}
			var events []Event
			deps := Deps{
				OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
				Probe:   func(context.Context, string, int, time.Duration) bool { return false },
				Sleep:   func(context.Context, time.Duration) error { return nil },
			}
			req := Request{
				Host:      "192.168.6.1",
				WorkDir:   t.TempDir(),
				ProfileID: tc.profileID,
			}
			opts := RestoreOptions{KeepSSH: tc.keepSSH,
				Tier:        tc.tier,
				ConfirmFull: tc.confirm,
			}
			res, err := RestoreStock(context.Background(), req, deps, opts, func(ev Event) { events = append(events, ev) })
			if err != nil {
				t.Fatalf("RestoreStock(%s): %v", tc.name, err)
			}
			if containsSubstring(sh.seen, "sendcmd 1 DB p PluginInfo") {
				t.Fatalf("auto profile on E2631 fell through to PluginInfo! seen=%v", sh.seen)
			}
			if res.SSHKept != tc.wantSSH {
				t.Fatalf("SSHKept=%v, want %v (res=%+v)", res.SSHKept, tc.wantSSH, res)
			}
			if _, ok := sh.files[LiteBinaryXZ]; ok {
				t.Fatal("zteplus-lite.xz was not removed")
			}
			for _, path := range liteResidualFiles {
				if _, ok := sh.files[path]; ok {
					t.Fatalf("uninstall left %s", path)
				}
			}
			if !tc.wantSSH {
				if _, ok := sh.files[liteDropbearXZPath]; ok {
					t.Fatal("dropbear.xz was not removed on full restore")
				}
			} else {
				if _, ok := sh.files[liteDropbearXZPath]; !ok {
					t.Fatal("dropbear.xz was unexpectedly removed on standard restore")
				}
			}
			if tc.wantSSH {
				again, err := RestoreStock(context.Background(), req, deps, opts, nil)
				if err != nil || !again.SSHKept || len(sh.files[liteDropbearXZPath]) == 0 {
					t.Fatalf("repeat cleanup lost SSH or failed: %v", err)
				}
			}
			if len(events) == 0 || events[len(events)-1].Step != StepDone {
				t.Fatalf("expected StepDone event, got %+v", events)
			}
		})
	}

	t.Run("auto_profile_full_config_bin_routes_via_boardtype", func(t *testing.T) {
		cleanBlob := syntheticE2631ConfigBlob(t, false)
		workDir := t.TempDir()
		cfgPath := filepath.Join(workDir, "e2631-clean.bin")
		if err := os.WriteFile(cfgPath, cleanBlob, 0o600); err != nil {
			t.Fatal(err)
		}
		sh := newLiteFakeShell(6 * 1024)
		seedLiteInstall(sh)
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			// Intentionally return empty model so routing relies on boardtype probe.
			deviceInfo: WebDeviceInfo{Model: "", Firmware: "V1.0.0.7B6.8000"},
		}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}
		res, err := RestoreStock(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     workDir,
			ProfileID:   "auto",
		}, deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    cfgPath,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock config.bin: %v", err)
		}
		if len(web.uploaded) != 1 || !res.Rebooted || !res.TelnetClosed || res.SSHKept {
			t.Fatalf("unexpected config.bin restore result: %+v uploaded=%d", res, len(web.uploaded))
		}
		if containsSubstring(sh.seen, "sendcmd 1 DB p PluginInfo") {
			t.Fatal("config.bin restore fell through to PluginInfo")
		}
	})

	t.Run("auto_profile_telnet_fallback_routes_via_boardtype", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		seedLiteInstall(sh)
		deps := Deps{
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort // simulate already-open Telnet
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		res, err := RestoreStock(context.Background(), Request{
			Host:           "192.168.6.1",
			TelnetPassword: "SynE2631Pass",
			WorkDir:        t.TempDir(),
			ProfileID:      "auto",
		}, deps, RestoreOptions{
			Tier:                RestoreStandard,
			AllowTelnetFallback: true,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock telnet fallback: %v", err)
		}
		if containsSubstring(sh.seen, "sendcmd 1 DB p PluginInfo") {
			t.Fatalf("telnet fallback fell through to PluginInfo! seen=%v", sh.seen)
		}
		if !res.SSHKept {
			t.Fatalf("standard restore must keep SSH, got %+v", res)
		}
		if _, ok := sh.files[LiteBinaryXZ]; ok {
			t.Fatal("zteplus-lite.xz was not removed over Telnet fallback")
		}
	})
}

func TestFormatLitePrintfChunksEscapesDash(t *testing.T) {
	payload := []byte("-n -e --help foo-bar\n--trailing-dash-")
	chunks := formatLitePrintfChunks(payload)
	if len(chunks) == 0 {
		t.Fatal("expected non-empty chunks")
	}
	var decoded []byte
	for _, ch := range chunks {
		if strings.Contains(ch, "-") {
			t.Fatalf("chunk contains unescaped '-': %q", ch)
		}
		decoded = append(decoded, decodePrintfFormat(ch)...)
	}
	if !strings.Contains(chunks[0], `\055`) {
		t.Fatalf("expected leading dash escaped as \\055, got %q", chunks[0])
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded %q != payload %q", decoded, payload)
	}
}

func TestLiteScriptsSafeAgainstSelfKillAndReextract(t *testing.T) {
	for name, body := range map[string]string{
		"liteSSHStartScript":    liteSSHStartScript,
		"liteSSHStopScript":     liteSSHStopScript,
		"liteBinStartScript":    liteBinStartScript,
		"liteBinStopScript":     liteBinStopScript,
		"liteMasterStartScript": liteMasterStartScript,
		"liteMasterStopScript":  liteMasterStopScript,
		"stopLiteDropbear":      stopLiteDropbearBody(),
		"stopLiteDaemonCmd":     stopLiteDaemonCmd(),
		"flushLiteFirewallCmd":  flushLiteFirewallCmd(),
		"liteResidueCheckCmd":   liteResidueCheckCommand(),
	} {
		// E2631 stock BusyBox v1.17.2 lacks `head`, `tail`, `mktemp`, `stat`, `base64`, `sha256sum`, `grep -qx`, and unconditional `readlink`.
		for _, banned := range []string{"| head", "head -", "tail -", "mktemp ", "stat -", "base64", "sha256sum", "grep -qx", "command -v readlink >/dev/null || exit"} {
			if strings.Contains(body, banned) {
				t.Fatalf("%s uses BusyBox v1.17.2-absent applet %q", name, banned)
			}
		}
	}
	for name, body := range map[string]string{
		"liteSSHStartScript": liteSSHStartScript,
		"liteSSHStopScript":  liteSSHStopScript,
		"liteBinStartScript": liteBinStartScript,
		"liteBinStopScript":  liteBinStopScript,
		"stopLiteDropbear":   stopLiteDropbearBody(),
		"stopLiteDaemonCmd":  stopLiteDaemonCmd(),
	} {
		if strings.Contains(body, `pgrep -f "/tmp/`) || strings.Contains(body, `pgrep -f '/tmp/`) || strings.Contains(body, `pgrep -f "$RUN/`) {
			t.Fatalf("%s contains self-matching pgrep -f pattern", name)
		}
		if strings.Contains(body, "killall dropbear") || strings.Contains(body, "killall -9 dropbear") {
			t.Fatalf("%s must never invoke broad killall dropbear", name)
		}
		if !strings.Contains(body, "[/]tmp/zteplus-lite/bin/") {
			t.Fatalf("%s missing [/] bracket trick", name)
		}
		if !strings.Contains(body, "$$") || !strings.Contains(body, "$PPID") {
			t.Fatalf("%s missing $$ / $PPID self-exclusion", name)
		}
	}
	if strings.Contains(stopLiteDropbearBody(), "'") {
		t.Fatalf("stopLiteDropbearBody must not contain single quotes: %s", stopLiteDropbearBody())
	}
	for name, start := range map[string]string{
		"liteSSHStartScript": liteSSHStartScript,
		"liteBinStartScript": liteBinStartScript,
	} {
		if !strings.Contains(start, `setsid /bin/sh -c 'echo "$$" > "$1"; shift; exec "$@"'`) {
			t.Fatalf("%s missing safe setsid pidfile exec wrapper", name)
		}
		if !strings.Contains(start, "wc -c") || !strings.Contains(start, "65536") || !strings.Contains(start, `mv -f "$_target" "$_target.1"`) {
			t.Fatalf("%s missing BusyBox-compatible log rotation (>65536 via wc -c)", name)
		}
	}
	if strings.Contains(liteSSHStartScript, " -F ") || strings.Contains(liteSSHStartScript, "\n            -F") {
		t.Fatal("liteSSHStartScript must not pass -F to dropbear (should daemonize via syslog)")
	}
	if !strings.Contains(liteSSHStartScript, `-P "$PIDFILE"`) {
		t.Fatal("liteSSHStartScript missing -P \"$PIDFILE\" for daemonized dropbear")
	}
	if !strings.Contains(liteSSHStartScript, ".dropbear.md5") {
		t.Fatal("liteSSHStartScript missing .dropbear.md5 check")
	}
	if !strings.Contains(liteBinStartScript, ".zteplus-lite.md5") || !strings.Contains(liteBinStartScript, ".ca.md5") {
		t.Fatal("liteBinStartScript missing .zteplus-lite.md5 / .ca.md5 checks")
	}
	if strings.Contains(liteBinStartScript, "GOMAXPROCS=1") {
		t.Fatal("liteBinStartScript must not force GOMAXPROCS=1 (breaks dual-core affinity unlock)")
	}
	if !strings.Contains(liteBinStartScript, "GOMEMLIMIT=20MiB GOGC=50") {
		t.Fatal("liteBinStartScript missing GOMEMLIMIT=20MiB GOGC=50")
	}
	for _, want := range []string{
		"/var/run/zteplus-lite-sup.pid",
		"/tmp/zteplus-lite/supervise.sh",
		"trap on_term TERM INT",
		"cleanup_fw",
		"RESTARTS",
		"120",
		"hexdump -n 20 -e '20/1 \"%02x\"'",
		"7f454c460101????????????????????????2800",
	} {
		if !strings.Contains(liteBinStartScript, want) {
			t.Fatalf("liteBinStartScript missing %q", want)
		}
	}
	for name, stop := range map[string]string{
		"liteBinStopScript": liteBinStopScript,
		"stopLiteDaemonCmd": stopLiteDaemonCmd(),
	} {
		supIdx := strings.Index(stop, "supervise.sh")
		if supIdx < 0 {
			t.Fatalf("%s missing supervisor stop handling", name)
		}
		if !strings.Contains(stop, "/var/run/zteplus-lite-sup.pid") {
			t.Fatalf("%s missing /var/run/zteplus-lite-sup.pid check", name)
		}
		if !strings.Contains(stop, "killall") || !strings.Contains(stop, "zteplus-lite") {
			t.Fatalf("%s missing killall zteplus-lite fallback", name)
		}
	}
	if !strings.Contains(stopLiteDaemonCmd(), "killall -TERM zteplus-lite") || !strings.Contains(stopLiteDaemonCmd(), "killall -KILL zteplus-lite") {
		t.Fatal("stopLiteDaemonCmd missing killall zteplus-lite fallback")
	}
	if strings.Index(liteBinStopScript, "signal_lite_sup -TERM") > strings.Index(liteBinStopScript, "signal_lite_daemon -TERM") {
		t.Fatal("liteBinStopScript must stop supervisor before daemon")
	}
	for name, fw := range map[string]string{
		"liteBinStopScript":    liteBinStopScript,
		"flushLiteFirewallCmd": flushLiteFirewallCmd(),
	} {
		for _, want := range []string{
			"ZTEPLUS_LITE_GUARD",
			"ZTEPLUS_PAUSED",
			"-E -- '-j ZTEPLUS_DNS_REDIR([[:space:]]|$)'",
			"-E -- '-j ZTEPLUS_PROXY_REDIR([[:space:]]|$)'",
			"-E -- '-j ZTEPLUS_PROXY_GUARD([[:space:]]|$)'",
			"-E -- '-j ZTEPLUS_LITE_GUARD([[:space:]]|$)'",
			"-E -- '-j ZTEPLUS_DNS6_GUARD([[:space:]]|$)'",
			"-E -- '-j ZTEPLUS_PAUSED([[:space:]]|$)'",
			"iptables -t filter -F ZTEPLUS_PAUSED",
			"iptables -t filter -X ZTEPLUS_PAUSED",
			"ip6tables -t filter -F ZTEPLUS_PAUSED",
			"ip6tables -t filter -X ZTEPLUS_PAUSED",
		} {
			if !strings.Contains(fw, want) {
				t.Fatalf("%s missing %q", name, want)
			}
		}
	}
}

func TestLiteInstallFlashPeakE2631Budgets(t *testing.T) {
	caGZ, err := gzipBytes(CACertBundle())
	if err != nil {
		t.Fatal(err)
	}
	adsGZ, err := gzipBytes([]byte(starterAdsTxt))
	if err != nil {
		t.Fatal(err)
	}
	dropbearXZ, err := EmbeddedDropbearARM5XZ()
	if err != nil {
		t.Fatal(err)
	}
	sshSteady := liteSSHSteadyState(int64(len(dropbearXZ)), 1024)
	profile := ztecfg.DeviceProfile{ID: "e2631", FirmwareMin: "V1.0.0.7B6.8000"}

	const (
		freeFirstOneStep = int64(4_676_648) // 4.46 MiB
		freeTwoStep      = int64(4_529_848) // 4.32 MiB after SSH
		freeUpgrade      = int64(2_883_584) // 2.75 MiB
		freeUpgradeNodes = int64(2_834_432) // 2.703 MiB (-48 KiB proxy-nodes.json)
		freeLegacyUpg    = int64(2_998_927) // 2.86 MiB
		freeTooLow       = int64(2_516_582) // 2.40 MiB
		realLiteXZSize   = int64(1_679_664) // 1.602 MiB current binary
		legacyLiteXZSize = int64(1_415_577) // 1.35 MiB legacy binary
	)

	makeLiteXZ := func(totalLen int64, fill byte) []byte {
		hdr := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}
		out := make([]byte, totalLen)
		copy(out, hdr)
		for i := len(hdr); i < len(out); i++ {
			out[i] = fill
		}
		return out
	}

	for _, tc := range []struct {
		name   string
		xzSize int64
	}{
		{"real_1679664B", realLiteXZSize},
		{"ceiling_1730150B", liteMaxXZBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staged := &stagedLiteArtifacts{
				daemonXZ: bytes.Repeat([]byte{1}, int(tc.xzSize)),
				caGZ:     caGZ,
				adsGZ:    adsGZ,
			}

			// 1. Fresh one-step install at 4.46 MiB free (SSH steady-state reserved, CA absent => 1x caGZ) -> PASS.
			shOneStep := newLiteFakeShell(freeFirstOneStep / 1024)
			pfOne, err := runLiteInstallPreflight(context.Background(), shOneStep, profile, "", sshSteady, staged, nil)
			if err != nil {
				t.Fatalf("4.46 MiB fresh one-step install rejected: %v", err)
			}
			wantFreshPeak := tc.xzSize + int64(len(caGZ)) + int64(len(adsGZ))*2 + 64*1024
			if pfOne.actualPeak != wantFreshPeak {
				t.Fatalf("actualPeak(fresh CA absent)=%d, want %d", pfOne.actualPeak, wantFreshPeak)
			}

			// 2. Two-step install at 4.32 MiB free after SSH (reserved=0, CA absent => 1x caGZ) -> PASS.
			shTwoStep := newLiteFakeShell(freeTwoStep / 1024)
			if _, err := runLiteInstallPreflight(context.Background(), shTwoStep, profile, "", 0, staged, nil); err != nil {
				t.Fatalf("4.32 MiB two-step install rejected: %v", err)
			}

			// The previous binary must remain recoverable on persistent storage.
			// These cases previously passed by crediting its logical length.
			for _, free := range []int64{freeUpgrade, freeUpgradeNodes, freeLegacyUpg} {
				sh := newLiteFakeShell(free / 1024)
				sz := tc.xzSize
				if free == freeLegacyUpg {
					sz = legacyLiteXZSize
				}
				sh.files[LiteBinaryXZ] = bytes.Repeat([]byte{2}, int(sz))
				sh.files[LiteCAGZPath] = caGZ
				sh.files[LiteConfigPath] = []byte("{}")
				sh.files[LiteAdsGZPath] = adsGZ
				if _, e := runLiteInstallPreflight(context.Background(), sh, profile, "preserve", 0, staged, nil); !errors.Is(e, ErrFlashFloor) {
					t.Fatalf("credited obsolete storage before safely switching, free=%d err=%v", free, e)
				}
				sh.statusFreeKB = 5 * 1024
				pf, e := runLiteInstallPreflight(context.Background(), sh, profile, "preserve", 0, staged, nil)
				if e != nil || pf.actualPeak != tc.xzSize+64*1024 {
					t.Fatalf("upgrade with both generations funded: %v %v", pf, e)
				}
			}
			// 5. Existing CA with different MD5 MUST budget 2x caGZ and NOT be reclaimable.
			shDiffCA := newLiteFakeShell(5 * 1024)
			shDiffCA.files[LiteBinaryXZ] = bytes.Repeat([]byte{2}, int(tc.xzSize))
			shDiffCA.files[LiteCAGZPath] = []byte("old-different-ca-bundle")
			shDiffCA.files[LiteConfigPath] = []byte("{}")
			shDiffCA.files[LiteAdsGZPath] = adsGZ
			pfDiffCA, err := runLiteInstallPreflight(context.Background(), shDiffCA, profile, "preserve", 0, staged, nil)
			if err != nil {
				t.Fatalf("unexpected error on diff CA upgrade with headroom: %v", err)
			}
			wantDiffCAPeak := tc.xzSize + int64(len(caGZ))*2 + 64*1024
			if pfDiffCA.actualPeak != wantDiffCAPeak {
				t.Fatalf("actualPeak(CA changed)=%d, want %d", pfDiffCA.actualPeak, wantDiffCAPeak)
			}
			tightFree := FlashFloorBytes + int64(len(caGZ))*2 + 64*1024 - 1
			shTight := newLiteFakeShell(tightFree / 1024)
			shTight.files[LiteBinaryXZ] = bytes.Repeat([]byte{2}, int(tc.xzSize))
			shTight.files[LiteCAGZPath] = []byte("old-different-ca-bundle")
			shTight.files[LiteConfigPath] = []byte("{}")
			shTight.files[LiteAdsGZPath] = adsGZ
			if _, err := runLiteInstallPreflight(context.Background(), shTight, profile, "preserve", 0, staged, nil); !errors.Is(err, ErrFlashFloor) {
				t.Fatalf("expected ErrFlashFloor when changed CA is not reclaimable, got %v", err)
			}

			// 6. Truly insufficient space (2.40 MiB free, no reclaimable) MUST fail with ErrFlashFloor.
			shLow := newLiteFakeShell(freeTooLow / 1024)
			if _, err := runLiteInstallPreflight(context.Background(), shLow, profile, "", 0, staged, nil); !errors.Is(err, ErrFlashFloor) {
				t.Fatalf("2.40 MiB free = %v, want ErrFlashFloor", err)
			}
		})
	}

	// End-to-end one-step install at 4.46 MiB free with real 1,679,664 B binary and SetupSSHIfNeeded=true.
	t.Run("one_step_e2e_446MiB_real_size", func(t *testing.T) {
		origHook := liteEphemeralServerHook
		liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
		defer func() { liteEphemeralServerHook = origHook }()

		cleanBlob := syntheticE2631ConfigBlob(t, false)
		sh := newLiteFakeShell(freeFirstOneStep / 1024)
		sshReady := false
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		litePath := filepath.Join(t.TempDir(), "zteplus-lite-arm5.xz")
		if err := os.WriteFile(litePath, makeLiteXZ(realLiteXZSize, 'L'), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := InstallZTEPlus(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631",
		}, Deps{
			NewWeb: func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) {
				if sshReady {
					return sh, nil
				}
				if len(sh.files[liteDropbearXZPath]) > 0 && containsSubstring(sh.seen, "/bin/sh "+liteSSHStartPath) {
					sshReady = true
					// Simulate SSH steady-state footprint written onto /status.
					sh.statusFreeKB = (freeFirstOneStep - sshSteady) / 1024
					return sh, nil
				}
				return nil, errors.New("ssh closed")
			},
			OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == ConsolePort && len(sh.files[LiteBinaryXZ]) > 0
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}, InstallOptions{
			ZteplusXZPath:    litePath,
			SetupSSHIfNeeded: true,
		}, nil)
		if err != nil {
			t.Fatalf("one-step E2E 4.46 MiB install failed: %v", err)
		}
		if !res.Installed {
			t.Fatalf("expected Installed=true, got %+v", res)
		}
	})
}

type rollbackSimShell struct {
	*liteFakeShell
	restartedOld bool

	failCmdSub string
}

func (s *rollbackSimShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if s.failCmdSub != "" && strings.Contains(cmd, s.failCmdSub) {
		return "", "simulated failure", 1, nil
	}
	if strings.Contains(cmd, " && /bin/sh "+liteBinStartPath) {
		s.mu.Lock()
		if string(s.files[LiteBinaryXZ]) == "OLD-V1-XZ" {
			s.restartedOld = true
		}
		s.mu.Unlock()
	}
	return s.liteFakeShell.Run(ctx, cmd)
}

func TestInstallZTEPlusLiteRollbackAndDeferredRecord(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	cleanBlob := syntheticE2631ConfigBlob(t, false)
	workDir := t.TempDir()
	baseShell := newLiteFakeShell(6 * 1024)
	baseShell.files[LiteBinaryXZ] = []byte("OLD-V1-XZ")
	baseShell.files[liteBinMD5Path] = []byte(liteMD5Hex([]byte("OLD-V1-XZ")) + "  zteplus-lite.xz\n")
	baseShell.files[LiteCAGZPath] = []byte("OLD-V1-CA")
	baseShell.files[liteBinStartPath] = []byte("#!/bin/sh\n# old\n")
	baseShell.files[liteBinStopPath] = []byte("#!/bin/sh\n# old\n")
	baseShell.files[LiteConfigPath] = []byte(`{"listen_http":"0.0.0.0:9099"}`)
	baseShell.files[LiteAdsGZPath] = []byte("OLD-ADS")

	sh := &rollbackSimShell{liteFakeShell: baseShell}
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false }, // health check fails!
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	litePath := filepath.Join(t.TempDir(), "zteplus-lite-arm5.xz")
	newXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("V2"), 128)...)
	if err := os.WriteFile(litePath, newXZ, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "e2631",
	}, deps, InstallOptions{ZteplusXZPath: litePath}, nil)
	if err == nil || !strings.Contains(err.Error(), "30 秒内就绪") {
		t.Fatalf("expected health check timeout error, got %v", err)
	}
	if string(sh.files[LiteBinaryXZ]) != "OLD-V1-XZ" {
		t.Fatalf("expected rollback to OLD-V1-XZ, got %q", sh.files[LiteBinaryXZ])
	}
	if string(sh.files[LiteCAGZPath]) != "OLD-V1-CA" {
		t.Fatalf("expected rollback to OLD-V1-CA, got %q", sh.files[LiteCAGZPath])
	}
	if !sh.restartedOld {
		t.Fatal("expected rollback to restart old start.sh")
	}
	if _, exists := sh.files[LiteRecordPath]; exists {
		t.Fatal("install-record.json must not be written before health check succeeds")
	}
	if !containsSubstring(sh.seen, "rm -f '/tmp/zteplus-lite/bin/zteplus-lite' '/tmp/zteplus-lite/.zteplus-lite.md5' '/tmp/zteplus-lite/ca-certificates.crt' '/tmp/zteplus-lite/.ca.md5'") {
		t.Fatalf("expected upgrade to delete stale RAM binary/CA and md5 markers, seen=%v", sh.seen)
	}
}

func TestLiteRestoreDoesNotEnableOriginallyDisabledUUAndReportsStopErrors(t *testing.T) {
	baseShell := newLiteFakeShell(6 * 1024)
	baseShell.qdCfg["QdUUplugindEnable"] = "0"
	baseShell.files[LiteBinaryXZ] = []byte("lite-bin")
	baseShell.files[liteDropbearXZPath] = []byte("dropbear")
	baseShell.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n")
	meta, _ := json.Marshal(liteCompanionMeta{
		SchemaVersion:    1,
		OriginalUUEnable: "0", // UU was originally disabled!
	})
	baseShell.files[LiteMetaPath] = meta

	sh := &rollbackSimShell{
		liteFakeShell: baseShell,
		failCmdSub:    "ZTEPLUS_LITE_GUARD", // force flushLiteFirewallCmd() rc=1
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	res, err := RestoreStock(context.Background(), Request{
		Host:      "192.168.6.1",
		WorkDir:   t.TempDir(),
		ProfileID: "e2631",
	}, deps, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, nil)
	if err != nil {
		t.Fatalf("RestoreStock: %v", err)
	}
	if sh.qdCfg["QdUUplugindEnable"] != "0" {
		t.Fatalf("RestoreFull enabled UU even though OriginalUUEnable was 0: %+v", sh.qdCfg)
	}
	if !res.Partial || !res.SSHKept || !containsSubstring(res.Warnings, "清理 ZTEPLUS 防火墙链未确认完成") {
		t.Fatalf("expected Partial=true SSHKept=true with firewall cleanup warning, got %+v", res)
	}
	if _, ok := sh.files[liteDropbearXZPath]; !ok {
		t.Fatal("Lite SSH must be preserved when firewall residue check fails")
	}
}

func TestSetupSSHLiteCleansUpNewDirsOnFailure(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	cleanBlob := syntheticE2631ConfigBlob(t, false)
	sh := newLiteFakeShell(6 * 1024)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	deps := Deps{
		NewWeb:     func(Request) WebAPI { return web },
		OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh failed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:      func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:      func(context.Context, time.Duration) error { return nil },
	}
	_, err := SetupSSH(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "e2631",
	}, deps, SetupSSHOptions{}, nil)
	if !errors.Is(err, ErrSSHNotVerified) {
		t.Fatalf("expected ErrSSHNotVerified, got %v", err)
	}
	if !containsSubstring(sh.seen, "rm -rf "+LiteSSHDir) {
		t.Fatalf("expected cleanup of newly created %s, seen=%v", LiteSSHDir, sh.seen)
	}
	if !containsSubstring(sh.seen, LiteHookDir) {
		t.Fatalf("expected cleanup of newly created %s, seen=%v", LiteHookDir, sh.seen)
	}
	if !containsSubstring(sh.seen, "rm -f '/tmp/zteplus-lite/bin/dropbear' '/tmp/zteplus-lite/bin/.dropbear.md5'") {
		t.Fatalf("expected non-fastPath cleanup of stale dropbear binary and md5 marker, seen=%v", sh.seen)
	}
}

var registerSynthTier1Once sync.Once

func ensureSynthTier1Profile(t *testing.T) {
	t.Helper()
	registerSynthTier1Once.Do(func() {
		err := ztecfg.RegisterProfile(ztecfg.DeviceProfile{
			ID:               "tier1-synth-test",
			DisplayName:      "Synthetic Tier1 Router",
			Model:            "SYNTH T1",
			BoardType:        "SYNTH_T1_BOARD",
			Keys:             []ztecfg.KeyPair{{Key: "SYNTKey000000000", IV: "SYNTIv0000000000"}},
			NoPluginPlatform: true,
			LitePlatform:     false,
		})
		if err != nil {
			t.Fatalf("RegisterProfile(tier1-synth-test): %v", err)
		}
	})
}

func TestProfileOptionsAndInspectSupportTierFull(t *testing.T) {
	opts := ProfileOptions()
	if len(opts) < 5 || opts[0].ID != "be5100" || opts[0].SupportTier != "full" || !opts[0].Capabilities.CanResetPanelPassword {
		t.Fatalf("unexpected ProfileOptions()[0]: %+v", opts)
	}
	env := newTestEnv(t)
	ins, err := Inspect(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect(be5100): %v", err)
	}
	if ins.SupportTier != "full" {
		t.Fatalf("Inspect(be5100).SupportTier = %q, want full", ins.SupportTier)
	}
}

func TestDownloadFileLiteHexdumpAndErrors(t *testing.T) {
	payload := []byte{0x00, 0x01, '\n', '\r', '\'', '"', 0xff, 'A', 'B', 0x7f}
	sh := newLiteFakeShell(8192)
	sh.files["/status/zteplus-lite/test.bin"] = payload

	t.Run("no_base64_uses_hexdump_and_md5", func(t *testing.T) {
		got, err := downloadFileLite(context.Background(), sh, "/status/zteplus-lite/test.bin")
		if err != nil {
			t.Fatalf("downloadFileLite: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("got %x, want %x", got, payload)
		}
		if !containsSubstring(sh.seen, "hexdump -v -e '1/1 \"%02x\"'") {
			t.Fatalf("expected hexdump read command, got %v", sh.seen)
		}
	})

	t.Run("base64_transport_uses_download_bytes", func(t *testing.T) {
		sh2 := newLiteFakeShell(8192)
		sh2.hasBase64 = true
		sh2.files["/status/zteplus-lite/test.bin"] = payload
		got, err := downloadFileLite(context.Background(), sh2, "/status/zteplus-lite/test.bin")
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("downloadFileLite(base64) = (%x, %v)", got, err)
		}
		if containsSubstring(sh2.seen, "hexdump -v") {
			t.Fatalf("expected direct DownloadBytes when base64 exists, got %v", sh2.seen)
		}
	})

	t.Run("missing_file_returns_err_not_exist", func(t *testing.T) {
		_, err := downloadFileLite(context.Background(), sh, "/status/zteplus-lite/missing.bin")
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("md5_mismatch_fails_closed", func(t *testing.T) {
		sh3 := newLiteFakeShell(8192)
		sh3.files["/status/zteplus-lite/corrupt.bin"] = payload
		sh3.md5Override["/status/zteplus-lite/corrupt.bin"] = strings.Repeat("f", 32)
		if _, err := downloadFileLite(context.Background(), sh3, "/status/zteplus-lite/corrupt.bin"); err == nil || !strings.Contains(err.Error(), "MD5") {
			t.Fatalf("expected MD5 error, got %v", err)
		}
	})
}

func TestRestoreStockLiteWithConfigOrderHostKeyAndResidue(t *testing.T) {
	cleanBlob := syntheticE2631ConfigBlob(t, false)
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "e2631-clean.bin")
	if err := os.WriteFile(cfgPath, cleanBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("host_key_changed_not_swallowed", func(t *testing.T) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		_, err := RestoreStock(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     workDir,
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, sshclient.ErrHostKeyChanged },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    cfgPath,
		}, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("err = %v, want ErrHostKeyChanged", err)
		}
		if len(web.uploaded) != 0 {
			t.Fatal("UploadConfig must not run after ErrHostKeyChanged")
		}
	})

	t.Run("residue_aborts_upload_and_keeps_lite_ssh", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		sh.files[liteDropbearXZPath] = []byte("dropbear")
		sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n")
		sh.residueOverride = "nat_dns=1\nnat_proxy=0\nfilter_guard=0\nfilter_proxy=0\nfilter_paused=0\nip6_dns6=0\nip6_paused=0\nbin_dir=0\nrun_bin=0\n"
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		res, err := RestoreStock(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     workDir,
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    cfgPath,
		}, nil)
		if err == nil || len(web.uploaded) != 0 {
			t.Fatalf("expected cleanup residue to abort UploadConfig, err=%v uploaded=%d", err, len(web.uploaded))
		}
		if res == nil || !res.SSHKept || !res.Partial {
			t.Fatalf("expected SSHKept=true Partial=true, got %+v", res)
		}
		if _, ok := sh.files[liteDropbearXZPath]; !ok {
			t.Fatal("dropbear.xz was deleted despite residue")
		}
	})

	t.Run("cleanup_runs_before_upload_config_and_telnet_fallback", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		sh.files[LiteBinaryXZ] = []byte("lite")
		sh.files[liteDropbearXZPath] = []byte("dropbear")
		var order []string
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		orderedWeb := &countingWebAPI{
			inner: web,
			onUpload: func() {
				order = append(order, "upload")
			},
		}
		tr := &liteOrderedTransport{
			inner: sh,
			onRun: func(cmd string) {
				if strings.Contains(cmd, "nat_dns=") {
					order = append(order, "residue_check")
				}
			},
		}
		res, err := RestoreStock(context.Background(), Request{
			Host:           "192.168.6.1",
			WebPassword:    "test-pw",
			TelnetPassword: "SynE2631Pass",
			WorkDir:        workDir,
			ProfileID:      "e2631",
		}, Deps{
			NewWeb:     func(Request) WebAPI { return orderedWeb },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh down") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && len(order) == 0
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			RestoreConfigBin:    true,
			ConfigBinPath:       cfgPath,
			AllowTelnetFallback: true,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock telnet fallback + config.bin: %v", err)
		}
		if len(order) < 2 || order[0] != "residue_check" || order[len(order)-1] != "upload" {
			t.Fatalf("expected residue_check before upload, got order=%v", order)
		}
		if !res.Rebooted || !res.TelnetClosed {
			t.Fatalf("unexpected result: %+v", res)
		}
	})
}

type liteOrderedTransport struct {
	inner Transport
	onRun func(string)
}

func (l *liteOrderedTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if l.onRun != nil {
		l.onRun(cmd)
	}
	return l.inner.Run(ctx, cmd)
}
func (l *liteOrderedTransport) UploadBytes(ctx context.Context, p string, d []byte, perm uint32) error {
	return l.inner.UploadBytes(ctx, p, d, perm)
}
func (l *liteOrderedTransport) DownloadBytes(ctx context.Context, p string) ([]byte, error) {
	return l.inner.DownloadBytes(ctx, p)
}
func (l *liteOrderedTransport) Close() error { return l.inner.Close() }

func TestLiteOfflineArtifactGuardrailsLiveVersionAndCASkip(t *testing.T) {
	origHealthVer := liteHealthVersionFunc
	defer func() { liteHealthVersionFunc = origHealthVer }()

	tmp := t.TempDir()
	// 1. Reject CRC64 XZ (header byte 7 != 0x01).
	crc64Path := filepath.Join(tmp, "crc64.xz")
	crc64XZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}, bytes.Repeat([]byte("A"), 64)...)
	if err := os.WriteFile(crc64Path, crc64XZ, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageLiteArtifacts(context.Background(), Deps{}, InstallOptions{ZteplusXZPath: crc64Path}, nil); err == nil || !strings.Contains(err.Error(), "CRC32") {
		t.Fatalf("expected CRC32 rejection, got %v", err)
	}

	// 2. Reject oversized XZ (> 1,677,721 B).
	bigPath := filepath.Join(tmp, "arm64.xz")
	bigXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, bytes.Repeat([]byte("B"), liteMaxXZBytes)...)
	if err := os.WriteFile(bigPath, bigXZ, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageLiteArtifacts(context.Background(), Deps{}, InstallOptions{ZteplusXZPath: bigPath}, nil); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("expected oversized rejection, got %v", err)
	}

	// 3. Reject ELF64 ARM64 binary and roll back.
	goodXZPath := filepath.Join(tmp, "lite.xz")
	goodXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("V2"), 128)...)
	if err := os.WriteFile(goodXZPath, goodXZ, 0o600); err != nil {
		t.Fatal(err)
	}
	cleanBlob := syntheticE2631ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	base := newLiteFakeShell(6 * 1024)
	base.files[LiteBinaryXZ] = []byte("OLD-V1")
	base.files[LiteConfigPath] = []byte("{}")
	base.elfHeaderOverride = "7f454c460201010000000000000000000200b700"
	shRB := &rollbackSimShell{liteFakeShell: base}
	_, err := InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "e2631",
	}, Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shRB, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}, InstallOptions{ZteplusXZPath: goodXZPath}, nil)
	if err == nil || !strings.Contains(err.Error(), "ELF32 LE ARM") {
		t.Fatalf("expected ELF32 LE ARM rejection, got %v", err)
	}
	if string(shRB.files[LiteBinaryXZ]) != "OLD-V1" {
		t.Fatalf("expected rollback to OLD-V1, got %q", shRB.files[LiteBinaryXZ])
	}

	// 4. Parse authoritative version from /api/health and skip re-uploading unchanged CA bundle.
	caGZ, err := gzipBytes(CACertBundle())
	if err != nil {
		t.Fatal(err)
	}
	shOK := newLiteFakeShell(6 * 1024)
	shOK.files[LiteCAGZPath] = caGZ
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"version":"0.2.3-beta"}`))
	}))
	defer ts.Close()
	liteHealthVersionFunc = func(ctx context.Context, _ string, _ int, timeout time.Duration) (string, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
		resp, err := (&http.Client{Timeout: timeout}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var body struct {
			OK      bool   `json:"ok"`
			Version string `json:"version"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return "", err
		}
		if !body.OK {
			return "", errors.New("not ok")
		}
		return body.Version, nil
	}
	res, err := InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "e2631",
	}, Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shOK, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		ProbeConsoleHTTP: func(context.Context, string, int, time.Duration) error {
			return nil
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}, InstallOptions{ZteplusXZPath: goodXZPath, SSHOptions: SetupSSHOptions{LockUpgrade: true}}, nil)
	if err != nil {
		t.Fatalf("InstallZTEPlus: %v", err)
	}
	if !res.PreExistingSSH || len(res.UpgradeSwitches) != 4 || shOK.switches["CloudServer.AutoUpgrade"] != "0" || res.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" {
		t.Fatal("existing SSH ownership or upgrade switches lost")
	}
	if res.Version != "0.2.3-beta" {
		t.Fatalf("res.Version = %q, want 0.2.3-beta", res.Version)
	}
	for _, p := range res.Uploaded {
		if p == LiteCAGZPath {
			t.Fatal("unchanged ca-certificates.crt.gz should have been skipped")
		}
	}
	var rec installRecord
	if err := json.Unmarshal(shOK.files[LiteRecordPath], &rec); err != nil || rec.Version != "0.2.3-beta" {
		t.Fatalf("install-record.json version = %q (err=%v), want 0.2.3-beta", rec.Version, err)
	}
}

func TestCheckUpdatesDistinguishesLiteProduct(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	validSHA := strings.Repeat("b", 64)

	signManifest := func(files []releaseEntry) []byte {
		m := releaseManifest{
			Version:     "2.0.0",
			Build:       "2.0.0+test",
			PublishedAt: "2026-12-20T00:00:00Z",
			URL:         "https://example.invalid/zteplus.xz",
			SHA256:      strings.Repeat("a", 64),
			Files:       files,
		}
		payload, err := m.canonicalPayload()
		if err != nil {
			t.Fatal(err)
		}
		m.ManifestSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		raw, _ := json.Marshal(m)
		return raw
	}

	rawNoLite := signManifest([]releaseEntry{
		{Name: "zteplus.xz", Kind: "zteplus", URL: "https://example.invalid/zteplus.xz", SHA256: validSHA},
	})
	rawLiteBadSHA := signManifest([]releaseEntry{
		{Name: "zteplus-lite-arm5.xz", Kind: "zteplus-lite", URL: "https://example.invalid/zteplus-lite-arm5.xz", SHA256: "short"},
	})
	rawLiteGood := signManifest([]releaseEntry{
		{Name: "zteplus-lite-arm5.xz", Kind: "zteplus-lite", URL: "https://example.invalid/zteplus-lite-arm5.xz", SHA256: validSHA},
	})

	for _, tc := range []struct {
		name      string
		raw       []byte
		product   string
		wantErr   bool
		wantAvail bool
	}{
		{"lite_missing_kind", rawNoLite, "zteplus-lite", false, false},
		{"lite_invalid_sha256", rawLiteBadSHA, "zteplus-lite", true, false},
		{"lite_valid_entry", rawLiteGood, "zteplus-lite", false, true},
		{"default_full_product", rawNoLite, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := Deps{
				DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return tc.raw, nil },
			}
			res, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
				CurrentRouterVersion: "1.0.0",
				RouterProduct:        tc.product,
				ReleasePublicKeys:    []string{pubB64},
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got res=%+v", tc.name, res)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckUpdates: %v", err)
			}
			if res.RouterUpdateAvailable != tc.wantAvail {
				t.Fatalf("RouterUpdateAvailable=%v, want %v", res.RouterUpdateAvailable, tc.wantAvail)
			}
		})
	}
}

func TestInspectConfigBinStateLiteOwdpts(t *testing.T) {
	xmlDoc := []byte(`<DB>
<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="OwdptsplugindEnable" val="1"/></Row></Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
</DB>`)
	e2631, _ := ztecfg.ProfileByID("e2631")
	be5100, _ := ztecfg.ProfileByID("be5100")

	cleanLite, flagsLite := InspectConfigBinState(xmlDoc, e2631)
	if cleanLite || !containsSubstring(flagsLite, "owdpts_lite_ssh") {
		t.Fatalf("expected dirty lite backup with owdpts_lite_ssh, got clean=%v flags=%v", cleanLite, flagsLite)
	}
	cleanFull, flagsFull := InspectConfigBinState(xmlDoc, be5100)
	if !cleanFull || len(flagsFull) != 0 {
		t.Fatalf("be5100 baseline must stay clean, got clean=%v flags=%v", cleanFull, flagsFull)
	}
}

func TestPlatformCapabilityGates(t *testing.T) {
	ensureSynthTier1Profile(t)

	// Generate two test keys for SSH key management on E2631 Lite.
	workDir := t.TempDir()
	keyPath := filepath.Join(workDir, "keys", "zteplus_ed25519")
	kp1, _, err := loadOrCreateKey(keyPath, false)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := sshclient.GenerateEd25519Keypair("second-device")
	if err != nil {
		t.Fatal(err)
	}
	shLite := newLiteFakeShell(6 * 1024)
	shLite.files[liteAuthorizedKeysPath] = []byte(kp1.PublicKeyLine + "\n" + kp2.PublicKeyLine + "\n")
	liteDeps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return shLite, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}

	// 1. ssh_keys.go: Lite auto routes to /status/zteplus-lite/ssh/authorized_keys (no base64!).
	entries, err := ListAuthorizedKeys(context.Background(), Request{
		Host:       "192.168.6.1",
		WorkDir:    workDir,
		SSHKeyPath: keyPath,
		ProfileID:  "auto",
	}, liteDeps)
	if err != nil || len(entries) != 2 {
		t.Fatalf("ListAuthorizedKeys(auto e2631) = (%v, %v), want 2 entries", entries, err)
	}
	updated, err := RemoveAuthorizedKey(context.Background(), Request{
		Host:       "192.168.6.1",
		WorkDir:    workDir,
		SSHKeyPath: keyPath,
		ProfileID:  "auto",
	}, liteDeps, kp2.Fingerprint)
	if err != nil || len(updated) != 1 || updated[0].Fingerprint != kp1.Fingerprint {
		t.Fatalf("RemoveAuthorizedKey(auto e2631) = (%+v, %v)", updated, err)
	}
	// Tier 1 fails closed.
	if _, err := ListAuthorizedKeys(context.Background(), Request{ProfileID: "tier1-synth-test"}, liteDeps); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("ListAuthorizedKeys(tier1) = %v, want ErrPluginPlatformUnsupported", err)
	}
	if _, err := RemoveAuthorizedKey(context.Background(), Request{ProfileID: "tier1-synth-test"}, liteDeps, kp2.Fingerprint); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("RemoveAuthorizedKey(tier1) = %v, want ErrPluginPlatformUnsupported", err)
	}

	// 2. panel_password.go: rejects e2631 pinned and auto, preserves ErrHostKeyChanged.
	if _, err := ResetPanelPassword(context.Background(), Request{ProfileID: "e2631"}, liteDeps, ResetPanelPasswordOptions{NewPassword: "Password123!"}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("ResetPanelPassword(e2631) = %v, want ErrPluginPlatformUnsupported", err)
	}
	if _, err := ResetPanelPassword(context.Background(), Request{ProfileID: "auto"}, liteDeps, ResetPanelPasswordOptions{NewPassword: "Password123!"}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("ResetPanelPassword(auto e2631) = %v, want ErrPluginPlatformUnsupported", err)
	}
	_, hkErr := ResetPanelPassword(context.Background(), Request{ProfileID: "be5100"}, Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, sshclient.ErrHostKeyChanged },
	}, ResetPanelPasswordOptions{NewPassword: "Password123!"}, nil)
	if !errors.Is(hkErr, sshclient.ErrHostKeyChanged) {
		t.Fatalf("ResetPanelPassword swallowed ErrHostKeyChanged: %v", hkErr)
	}

	// 3. stock_tuning.go: auto mode re-checks after boardtype probe on both Authorize & Rollback.
	if _, err := AuthorizeStockTuning(context.Background(), Request{Host: "192.168.6.1", WorkDir: workDir, ProfileID: "auto"}, liteDeps, AuthorizeStockTuningOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("AuthorizeStockTuning(auto e2631) = %v, want ErrPluginPlatformUnsupported", err)
	}
	if _, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.6.1", WorkDir: workDir, ProfileID: "auto"}, liteDeps, RollbackStockTuningOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("RollbackStockTuning(auto e2631) = %v, want ErrPluginPlatformUnsupported", err)
	}

	// 4. upgrade.go: tier1 fails closed; lite mirrors OriginalSwitches to LiteMetaPath;
	// setupSSHLite preserves local saved switches instead of overwriting with "0".
	if _, err := LockUpgradeSwitches(context.Background(), Request{ProfileID: "tier1-synth-test"}, liteDeps, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
		t.Fatalf("LockUpgradeSwitches(tier1) = %v, want ErrPluginPlatformUnsupported", err)
	}
	upWorkDir := t.TempDir()
	if _, err := LockUpgradeSwitches(context.Background(), Request{Host: "192.168.6.1", WorkDir: upWorkDir, ProfileID: "e2631"}, liteDeps, nil); err != nil {
		t.Fatalf("LockUpgradeSwitches(e2631): %v", err)
	}
	metaAfterLock, err := readLiteCompanionMeta(context.Background(), shLite)
	if err != nil || metaAfterLock == nil || metaAfterLock.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" {
		t.Fatalf("expected original switches mirrored into LiteMetaPath, got (%+v, %v)", metaAfterLock, err)
	}
	// Delete LiteMetaPath while switches are already 0, then run SetupSSH — must merge local fallback!
	delete(shLite.files, LiteMetaPath)
	shLite.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n")
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()
	cleanBlob := syntheticE2631ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: cleanBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
	}
	sshRes, err := SetupSSH(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     upWorkDir,
		ProfileID:   "e2631",
	}, Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shLite, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(e2631 merge local switches): %v", err)
	}
	if sshRes.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" {
		t.Fatalf("setupSSHLite overwrote saved original switch with %q, want 1", sshRes.OriginalSwitches["CloudServer.AutoUpgrade"])
	}
	metaAfterSetup, err := readLiteCompanionMeta(context.Background(), shLite)
	if err != nil || metaAfterSetup == nil || metaAfterSetup.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" {
		t.Fatalf("expected LiteMetaPath to preserve original switch 1, got (%+v, %v)", metaAfterSetup, err)
	}
}

func TestStageLiteArtifactsPrefersEntryAndLiteVersion(t *testing.T) {
	liteXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("LITE-VER"), 64)...)
	liteSHA := AssetDigest(liteXZ)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	cases := []struct {
		name     string
		appVer   string
		liteVer  string
		entryVer string
		wantVer  string
	}{
		{"entry_version_wins", "1.1.5", "0.1.0-beta", "0.2.0-beta", "0.2.0-beta"},
		{"lite_version_beats_app_version", "1.1.5", "0.1.0-beta", "", "0.1.0-beta"},
		{"legacy_fallback_to_app_version", "1.1.5", "", "", "1.1.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest := signTestManifest(t, releaseManifest{
				Version:     tc.appVer,
				LiteVersion: tc.liteVer,
				Build:       tc.appVer + "+test",
				PublishedAt: "2026-12-20T12:00:00Z",
				URL:         "https://example.invalid/zteplus.xz",
				SHA256:      strings.Repeat("a", 64),
				Size:        1024,
				Files: []releaseEntry{
					{
						Name:    "zteplus-lite-arm5.xz",
						Kind:    "zteplus-lite",
						Version: tc.entryVer,
						URL:     "https://example.invalid/zteplus-lite-arm5.xz",
						SHA256:  liteSHA,
					},
				},
			}, priv)
			rawMan, mErr := json.Marshal(manifest)
			if mErr != nil {
				t.Fatal(mErr)
			}
			deps := Deps{
				DownloadArtifact: func(_ context.Context, url, want string) ([]byte, error) {
					if strings.Contains(url, "manifest.json") {
						return rawMan, nil
					}
					if !strings.EqualFold(want, liteSHA) {
						return nil, fmt.Errorf("unexpected sha pin %q", want)
					}
					return liteXZ, nil
				},
			}
			staged, sErr := stageLiteArtifacts(context.Background(), deps, InstallOptions{
				ManifestURL:       "https://example.invalid/manifest.json",
				ReleasePublicKeys: []string{pubB64},
			}, nil)
			if sErr != nil {
				t.Fatalf("stageLiteArtifacts(%s): %v", tc.name, sErr)
			}
			if staged.manifestVersion != tc.wantVer {
				t.Fatalf("manifestVersion = %q, want %q", staged.manifestVersion, tc.wantVer)
			}
		})
	}
}

func TestLiteStopRunCmdPreservesTelnetShell(t *testing.T) {
	cmd := liteStopRunCmd()
	if !strings.HasPrefix(cmd, "( ") || !strings.HasSuffix(cmd, " )") {
		t.Fatalf("expected subshell: %s", cmd)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh unavailable")
	}
	script := filepath.Join(t.TempDir(), "stop.sh")
	if err := os.WriteFile(script, []byte("exit 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = strings.ReplaceAll(cmd, liteStopScriptPath, `"$1"`)
	out, err := exec.Command(sh, "-c", "{ "+cmd+`; }; printf 'rc=%d' "$?"`, "sh", script).CombinedOutput()
	if err != nil || string(out) != "rc=7" {
		t.Fatalf("sentinel = %q, err = %v", out, err)
	}
}

func TestLiteScriptsValidPOSIXSyntax(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh syntax check skipped on Windows")
	}
	scripts := map[string]string{
		"liteHookStartScript":     liteHookStartScript,
		"liteHookStopScript":      liteHookStopScript,
		"liteMasterStartScript":   liteMasterStartScript,
		"liteMasterStopScript":    liteMasterStopScript,
		"liteSSHStartScript":      liteSSHStartScript,
		"liteSSHStopScript":       liteSSHStopScript,
		"liteBinStartScript":      liteBinStartScript,
		"liteBinStopScript":       liteBinStopScript,
		"liteFlushFirewallBody":   liteFlushFirewallBody,
		"flushLiteFirewallCmd":    flushLiteFirewallCmd(),
		"stopLiteDropbearBody":    stopLiteDropbearBody(),
		"stopLiteDropbearCmdDet":  stopLiteDropbearCmd(true),
		"stopLiteDaemonBody":      stopLiteDaemonBody(),
		"stopLiteDaemonCmd":       stopLiteDaemonCmd(),
		"liteStopRunCmd":          liteStopRunCmd(),
		"liteResidueCheckCommand": liteResidueCheckCommand(),
	}
	for name, body := range scripts {
		cmd := exec.Command("/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(body + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s failed POSIX sh -n syntax check: %v\noutput: %s\nscript: %s", name, err, string(out), body)
		}
	}
	// Ensure single-line commands have no raw newlines (safe over Telnet too) and no "do;" / "then;".
	for name, body := range map[string]string{
		"flushLiteFirewallCmd":    flushLiteFirewallCmd(),
		"stopLiteDropbearBody":    stopLiteDropbearBody(),
		"stopLiteDaemonBody":      stopLiteDaemonBody(),
		"stopLiteDaemonCmd":       stopLiteDaemonCmd(),
		"liteStopRunCmd":          liteStopRunCmd(),
		"liteResidueCheckCommand": liteResidueCheckCommand(),
	} {
		if strings.Contains(body, "\n") {
			t.Fatalf("%s contains newline (breaks Telnet single-line execution): %q", name, body)
		}
		if strings.Contains(body, "do;") || strings.Contains(body, "then;") {
			t.Fatalf("%s contains invalid POSIX token do;/then;: %q", name, body)
		}
	}
	if n := len(stopLiteDaemonCmd()); n >= 2200 {
		t.Fatalf("stopLiteDaemonCmd length = %d, want < 2200", n)
	}
	if n := len(liteStopRunCmd()); n >= 900 {
		t.Fatalf("liteStopRunCmd length = %d, want < 900", n)
	}
	if n := len(liteResidueCheckCommand()); n >= 900 {
		t.Fatalf("liteResidueCheckCommand length = %d, want < 900", n)
	}
}

type unreadableMTDShell struct {
	*liteFakeShell
}

func (s *unreadableMTDShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "/sys/class/mtd/mtd*/bad_blocks") {
		return "0 0\n", "", 0, nil
	}
	return s.liteFakeShell.Run(ctx, cmd)
}

func TestLiteRunStopDaemonStagingAndFallback(t *testing.T) {
	sh := newLiteFakeShell(6 * 1024)
	if _, _, code, err := runLiteStopDaemon(context.Background(), sh); err != nil || code != 0 {
		t.Fatalf("runLiteStopDaemon staged = (code=%d, err=%v)", code, err)
	}
	if got := string(sh.files[liteStopScriptPath]); !strings.HasPrefix(got, "#!/bin/sh\n") || !strings.Contains(got, "killall -TERM zteplus-lite") {
		t.Fatalf("staged stop script unexpected: %q", got)
	}
	var sawRun, sawCheck bool
	for _, cmd := range sh.seen {
		if cmd == liteStopRunCmd() {
			sawRun = true
		}
		if cmd == liteStoppedCheck {
			sawCheck = true
		}
	}
	if !sawRun || !sawCheck {
		t.Fatalf("expected staged exec %q followed by liteStoppedCheck, seen=%v", liteStopRunCmd(), sh.seen)
	}
	// Regression: outer staged command must never embed supervise.sh in sh -c
	// cmdline (otherwise legacy /status/zteplus-lite/bin/stop.sh pgrep -f kills
	// its own grandparent SSH shell with SIGTERM / rc=143).
	if strings.Contains(liteStopRunCmd(), "supervise.sh") {
		t.Fatalf("liteStopRunCmd must not mention supervise.sh in outer sh -c cmdline: %q", liteStopRunCmd())
	}
	if strings.Contains(liteBinStopScript, `*"/tmp/zteplus-lite/supervise.sh"*`) || strings.Contains(stopLiteDaemonBody(), `*"$B/supervise.sh"*`) {
		t.Fatal("is_lite_sup_pid must match arg0/arg1 strictly rather than substring-matching sh -c cmdline")
	}

	// Fallback to stopLiteDaemonCmd() when tmpfs upload fails.
	failUpload := &rollbackSimShell{liteFakeShell: newLiteFakeShell(6 * 1024), failCmdSub: "mkdir -p '/tmp'"}
	if _, _, code, err := runLiteStopDaemon(context.Background(), failUpload); err != nil || code != 0 {
		t.Fatalf("runLiteStopDaemon fallback = (code=%d, err=%v)", code, err)
	}
	if !containsSubstring(failUpload.seen, stopLiteDaemonCmd()) {
		t.Fatalf("expected fallback to stopLiteDaemonCmd(), seen=%v", failUpload.seen)
	}
}

func TestLiteInstallNANDBadBlockTolerance(t *testing.T) {
	profile, ok := ztecfg.ProfileByID("e2631")
	if !ok {
		t.Fatal("e2631 profile missing")
	}
	caGZ, err := gzipBytes(CACertBundle())
	if err != nil {
		t.Fatal(err)
	}
	adsGZ, err := gzipBytes([]byte(starterAdsTxt))
	if err != nil {
		t.Fatal(err)
	}
	staged := &stagedLiteArtifacts{
		daemonXZ: bytes.Repeat([]byte("L"), 512),
		caGZ:     caGZ,
		adsGZ:    adsGZ,
	}

	t.Run("tolerates_single_factory_bad_block_with_warning", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		sh.badBlocks = 1
		var warned bool
		pf, err := runLiteInstallPreflight(context.Background(), sh, profile, "auto", 0, staged, func(e Event) {
			if e.Level == LevelWarn && strings.Contains(e.Title, "NAND 坏块") {
				warned = true
			}
		})
		if err != nil {
			t.Fatalf("expected badBlocks=1 to be tolerated, got %v", err)
		}
		if pf.badBlocks != 1 || !warned {
			t.Fatalf("expected pf.badBlocks=1 and warning event, got pf=%+v warned=%v", pf, warned)
		}
	})

	t.Run("rejects_above_max_allowed", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		sh.badBlocks = MaxAllowedNANDBadBlocks + 1
		_, err := runLiteInstallPreflight(context.Background(), sh, profile, "auto", 0, staged, nil)
		if err == nil || !strings.Contains(err.Error(), "安全阈值") {
			t.Fatalf("expected rejection above MaxAllowedNANDBadBlocks, got %v", err)
		}
	})

	t.Run("rejects_unverified_bad_block_count", func(t *testing.T) {
		sh := &unreadableMTDShell{liteFakeShell: newLiteFakeShell(6 * 1024)}
		_, err := runLiteInstallPreflight(context.Background(), sh, profile, "auto", 0, staged, nil)
		if err == nil || !strings.Contains(err.Error(), "未能读取任何 MTD NAND 坏块计数") {
			t.Fatalf("expected rejection when bad block count is unverified, got %v", err)
		}
	})
}

func TestLiteRuntimeCleanupPrevRollbackAndConfigReset(t *testing.T) {
	t.Run("stdRemove_cleans_runtime_residue_and_RestoreFull_cleans_logs", func(t *testing.T) {
		sh := newLiteFakeShell(6 * 1024)
		sh.files[LiteBinaryXZ] = []byte("lite")
		sh.files[liteDropbearXZPath] = []byte("dropbear")
		meta, _ := json.Marshal(liteCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
		sh.files[LiteMetaPath] = meta
		sh.files[LiteHookDir+"/start.sh"] = []byte("#!/bin/sh\n")
		sh.files[liteMasterStartPath] = []byte("#!/bin/sh\n")
		sh.files[liteMasterStopPath] = []byte("#!/bin/sh\n")
		sh.files[LiteDir+"/proxy-nodes.json"] = []byte(`{"nodes":[]}`)
		sh.files[LiteDir+"/.config.tmp.1"] = []byte("tmp")
		sh.files[LiteDir+"/.proxy-nodes.tmp.1"] = []byte("tmp")
		for _, path := range liteResidualFiles {
			sh.files[path] = []byte("fixture")
		}
		sh.files[LiteRunDir+"/ads-live.txt"] = []byte("ads")
		sh.files[LiteRunDir+"/lite.log"] = []byte("log")
		sh.files[LiteRunDir+"/lite.log.1"] = []byte("log1")
		sh.files[LiteRunDir+"/.feed.1"] = []byte("feed")
		sh.files[LiteRunDir+"/.ads-live.tmp.1"] = []byte("tmp")
		sh.files[LiteRunDir+"/.proxy-domains.tmp.1"] = []byte("tmp")
		sh.files["/var/log/zteplus-lite.log"] = []byte("log")
		sh.files["/var/log/zteplus-lite-ssh.log"] = []byte("sshlog")

		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}

		// Standard uninstall cleans runtime residue while keeping SSH, hook, and start/stop scripts.
		if _, err := RestoreStock(context.Background(), Request{
			Host:      "192.168.6.1",
			WorkDir:   t.TempDir(),
			ProfileID: "e2631",
		}, deps, RestoreOptions{Tier: RestoreStandard}, nil); err != nil {
			t.Fatalf("RestoreStandard: %v", err)
		}
		for _, path := range liteResidualFiles {
			if _, ok := sh.files[path]; ok {
				t.Fatalf("residual %s", path)
			}
		}
		var rmCmd string
		for _, c := range sh.seen {
			if strings.HasPrefix(c, "rm -rf ") && strings.Contains(c, LiteBinDir) {
				rmCmd = c
				break
			}
		}
		for _, want := range []string{
			LiteDir + "/proxy-nodes.json",
			LiteDir + "/.config.tmp.*",
			LiteDir + "/.proxy-nodes.tmp.*",
			LiteRunDir + "/proxy-domains.txt",
			LiteRunDir + "/ads-live.txt",
			LiteRunDir + "/lite.log*",
			LiteRunDir + "/.feed.*",
			LiteRunDir + "/.ads-live.tmp.*",
			LiteRunDir + "/.proxy-domains.tmp.*",
			"/var/log/zteplus-lite.log*",
		} {
			if !strings.Contains(rmCmd, want) {
				t.Errorf("stdRemove missing %q: %s", want, rmCmd)
			}
		}
		for _, kept := range []string{
			liteDropbearXZPath,
			LiteHookDir + "/start.sh",
			liteMasterStartPath,
			liteMasterStopPath,
			"/var/log/zteplus-lite-ssh.log",
		} {
			if _, ok := sh.files[kept]; !ok {
				t.Errorf("RestoreStandard unexpectedly removed %s", kept)
			}
		}

		// Full uninstall removes both /var/log/zteplus-lite.log* and /var/log/zteplus-lite-ssh.log*.
		if _, err := RestoreStock(context.Background(), Request{
			Host:      "192.168.6.1",
			WorkDir:   t.TempDir(),
			ProfileID: "e2631",
		}, deps, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, nil); err != nil {
			t.Fatalf("RestoreFull: %v", err)
		}
		if !containsSubstring(sh.seen, "/var/log/zteplus-lite.log* /var/log/zteplus-lite-ssh.log*") {
			t.Fatalf("RestoreFull did not remove lite & ssh logs, seen=%v", sh.seen)
		}
	})

	t.Run("config_reset_deletes_proxy_nodes_and_rollback_restores_them", func(t *testing.T) {
		cleanBlob := syntheticE2631ConfigBlob(t, false)
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: cleanBlob,
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631", Firmware: "V1.0.0.7B6.8000"},
		}
		litePath := filepath.Join(t.TempDir(), "zteplus-lite-arm5.xz")
		newXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("V2"), 128)...)
		if err := os.WriteFile(litePath, newXZ, 0o600); err != nil {
			t.Fatal(err)
		}

		// Case A: failed reset upgrade rolls back proxy-nodes.json from prev/.
		baseFail := newLiteFakeShell(6 * 1024)
		baseFail.files[LiteBinaryXZ] = []byte("OLD-V1-XZ")
		baseFail.files[LiteConfigPath] = []byte(`{"listen_http":"0.0.0.0:9099"}`)
		baseFail.files[LiteDir+"/proxy-nodes.json"] = []byte(`{"nodes":[{"name":"keep-me"}]}`)
		shFail := &rollbackSimShell{liteFakeShell: baseFail}
		_, err := InstallZTEPlus(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return shFail, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, InstallOptions{
			ZteplusXZPath: litePath,
			ConfigMode:    "reset",
		}, nil)
		if err == nil {
			t.Fatal("expected health check failure on Case A")
		}
		if got := string(shFail.files[LiteDir+"/proxy-nodes.json"]); got != `{"nodes":[{"name":"keep-me"}]}` {
			t.Fatalf("rollback failed to restore proxy-nodes.json, got %q", got)
		}

		// Case B: succeeding reset upgrade removes proxy-nodes.json.
		baseOK := newLiteFakeShell(6 * 1024)
		baseOK.files[LiteBinaryXZ] = []byte("OLD-V1-XZ")
		baseOK.files[LiteConfigPath] = []byte(`{"listen_http":"0.0.0.0:9099"}`)
		baseOK.files[LiteDir+"/proxy-nodes.json"] = []byte(`{"nodes":[{"name":"drop-me"}]}`)
		shOK := &rollbackSimShell{liteFakeShell: baseOK}
		if _, err := InstallZTEPlus(context.Background(), Request{
			Host:        "192.168.6.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631",
		}, Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return shOK, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return true },
			Sleep:   func(context.Context, time.Duration) error { return nil },
		}, InstallOptions{
			ZteplusXZPath: litePath,
			ConfigMode:    "reset",
		}, nil); err != nil {
			t.Fatalf("Case B reset upgrade failed: %v", err)
		}
		if _, exists := shOK.files[LiteDir+"/proxy-nodes.json"]; exists {
			t.Fatal("configMode=reset left proxy-nodes.json behind")
		}
	})
}

func TestLiteFlushFirewallPausedIPv4AndIPv6(t *testing.T) {
	for name, script := range map[string]string{
		"liteFlushFirewallBody": liteFlushFirewallBody,
		"flushLiteFirewallCmd":  flushLiteFirewallCmd(),
	} {
		for _, want := range []string{
			"iptables -t filter -S FORWARD",
			"iptables -t filter -D FORWARD $args",
			"iptables -t filter -F ZTEPLUS_PAUSED",
			"iptables -t filter -X ZTEPLUS_PAUSED",
			"ip6tables -t filter -S FORWARD",
			"ip6tables -t filter -D FORWARD $args",
			"ip6tables -t filter -F ZTEPLUS_PAUSED",
			"ip6tables -t filter -X ZTEPLUS_PAUSED",
			"-E -- '-j ZTEPLUS_PAUSED([[:space:]]|$)'",
		} {
			if !strings.Contains(script, want) {
				t.Fatalf("%s missing %q", name, want)
			}
		}
		if runtime.GOOS != "windows" {
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(script + "\n")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s failed /bin/sh -n: %v\n%s", name, err, out)
			}
		}
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Execute both multiline liteFlushFirewallBody and one-line flushLiteFirewallCmd()
	// against stateful fake iptables/ip6tables stubs to prove IPv4 and IPv6
	// FORWARD jumps to ZTEPLUS_PAUSED are deleted, flushed, and removed without
	// touching unrelated chains/rules.
	for name, script := range map[string]string{
		"liteFlushFirewallBody": liteFlushFirewallBody,
		"flushLiteFirewallCmd":  flushLiteFirewallCmd(),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			v4State := filepath.Join(dir, "v4.rules")
			v6State := filepath.Join(dir, "v6.rules")
			logFile := filepath.Join(dir, "ops.log")
			initialV4 := strings.Join([]string{
				"-P FORWARD ACCEPT",
				"-N ZTEPLUS_PAUSED",
				"-A FORWARD -i br0 -j ZTEPLUS_PAUSED",
				"-A FORWARD -j ZTEPLUS_PAUSED",
				"-A FORWARD -j ZTEPLUS_PAUSED_OTHER",
				"-A FORWARD -j ACCEPT",
				"-A ZTEPLUS_PAUSED -m mac --mac-source AA:BB:CC:DD:EE:FF -j DROP",
			}, "\n") + "\n"
			initialV6 := strings.Join([]string{
				"-P FORWARD ACCEPT",
				"-N ZTEPLUS_PAUSED",
				"-A FORWARD -i br0 -j ZTEPLUS_PAUSED",
				"-A FORWARD -j ZTEPLUS_PAUSED",
				"-A FORWARD -j ZTEPLUS_PAUSED_OTHER",
				"-A FORWARD -j ACCEPT",
				"-A ZTEPLUS_PAUSED -m mac --mac-source AA:BB:CC:DD:EE:FF -j DROP",
			}, "\n") + "\n"
			if err := os.WriteFile(v4State, []byte(initialV4), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(v6State, []byte(initialV6), 0o600); err != nil {
				t.Fatal(err)
			}

			harness := fmt.Sprintf(`
V4=%s
V6=%s
LOG=%s
fake_tbl() {
    tool="$1"; state="$2"; shift 2
    tbl="filter"
    if [ "$1" = "-t" ]; then tbl="$2"; shift 2; fi
    [ "$tbl" = "filter" ] || return 0
    op="$1"; chain="$2"; shift 2
    case "$op" in
        -S)
            if [ -n "$chain" ]; then
                grep -E "^(-P $chain |-A $chain )" "$state" 2>/dev/null || true
            else
                cat "$state"
            fi
            ;;
        -D)
            target="-A $chain $*"
            printf '%%s -t %%s -D %%s %%s\n' "$tool" "$tbl" "$chain" "$*" >>"$LOG"
            grep -Fv -x -- "$target" "$state" >"$state.tmp" || true
            mv -f "$state.tmp" "$state"
            ;;
        -F)
            printf '%%s -t %%s -F %%s\n' "$tool" "$tbl" "$chain" >>"$LOG"
            grep -Ev "^-A $chain " "$state" >"$state.tmp" || true
            mv -f "$state.tmp" "$state"
            ;;
        -X)
            printf '%%s -t %%s -X %%s\n' "$tool" "$tbl" "$chain" >>"$LOG"
            grep -Fv -x -- "-N $chain" "$state" >"$state.tmp" || true
            mv -f "$state.tmp" "$state"
            ;;
    esac
}
iptables() { fake_tbl iptables "$V4" "$@"; }
ip6tables() { fake_tbl ip6tables "$V6" "$@"; }
`, shellQuote(v4State), shellQuote(v6State), shellQuote(logFile))

			cmd := exec.Command("/bin/sh", "-c", harness+"\n"+script+"\n")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("execute %s: %v\n%s", name, err, out)
			}

			opsBytes, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatalf("read ops log: %v", err)
			}
			ops := string(opsBytes)
			for _, wantOp := range []string{
				"iptables -t filter -D FORWARD -i br0 -j ZTEPLUS_PAUSED",
				"iptables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
				"iptables -t filter -F ZTEPLUS_PAUSED",
				"iptables -t filter -X ZTEPLUS_PAUSED",
				"ip6tables -t filter -D FORWARD -i br0 -j ZTEPLUS_PAUSED",
				"ip6tables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
				"ip6tables -t filter -F ZTEPLUS_PAUSED",
				"ip6tables -t filter -X ZTEPLUS_PAUSED",
			} {
				if !strings.Contains(ops, wantOp) {
					t.Errorf("%s did not execute %q\nops:\n%s", name, wantOp, ops)
				}
			}

			for label, p := range map[string]string{"ipv4": v4State, "ipv6": v6State} {
				remBytes, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				rem := string(remBytes)
				if strings.Contains(rem, "-N ZTEPLUS_PAUSED") ||
					strings.Contains(rem, "-j ZTEPLUS_PAUSED\n") ||
					strings.Contains(rem, "-A ZTEPLUS_PAUSED ") {
					t.Errorf("%s left %s ZTEPLUS_PAUSED residue:\n%s", name, label, rem)
				}
				if !strings.Contains(rem, "-A FORWARD -j ZTEPLUS_PAUSED_OTHER") ||
					!strings.Contains(rem, "-A FORWARD -j ACCEPT") {
					t.Errorf("%s clobbered unrelated %s rules:\n%s", name, label, rem)
				}
			}
		})
	}
}

type shEvalTransport struct {
	prefix     string
	pathPrefix string
}

func (s shEvalTransport) Run(_ context.Context, cmd string) (string, string, int, error) {
	rewritten := cmd
	if s.pathPrefix != "" {
		rewritten = strings.ReplaceAll(rewritten, LiteBinDir, filepath.Join(s.pathPrefix, "bin"))
		rewritten = strings.ReplaceAll(rewritten, LiteRunDir+"/bin/zteplus-lite", filepath.Join(s.pathPrefix, "run-lite"))
	}
	c := exec.Command("/bin/sh", "-c", s.prefix+"\n"+rewritten)
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
		}
		return stdout.String(), stderr.String(), 1, err
	}
	return stdout.String(), stderr.String(), 0, nil
}
func (shEvalTransport) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (shEvalTransport) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (shEvalTransport) Close() error                                              { return nil }

func TestLiteCheckResiduePausedIPv4AndIPv6(t *testing.T) {
	if runtime.GOOS != "windows" {
		for _, tc := range []struct {
			name        string
			v4Filter    string
			v6Filter    string
			v4FilterErr bool
			v6FilterErr bool
			wantResidue []string
			wantErr     bool
		}{
			{
				name:     "clean_zero_residue_ignores_similar_names",
				v4Filter: "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_PAUSED_OTHER\n",
				v6Filter: "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_PAUSED_OTHER\n",
			},
			{
				name:        "detects_ipv4_paused_jump",
				v4Filter:    "-P FORWARD ACCEPT\n-A FORWARD -i br0 -j ZTEPLUS_PAUSED\n",
				v6Filter:    "-P FORWARD ACCEPT\n",
				wantResidue: []string{"filter_paused"},
			},
			{
				name:        "detects_ipv4_paused_chain_only",
				v4Filter:    "-P FORWARD ACCEPT\n-N ZTEPLUS_PAUSED\n",
				v6Filter:    "-P FORWARD ACCEPT\n",
				wantResidue: []string{"filter_paused"},
			},
			{
				name:        "detects_ipv6_paused_jump",
				v4Filter:    "-P FORWARD ACCEPT\n",
				v6Filter:    "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_PAUSED\n",
				wantResidue: []string{"ip6_paused"},
			},
			{
				name:        "detects_both_ipv4_and_ipv6_paused",
				v4Filter:    "-N ZTEPLUS_PAUSED\n-A FORWARD -j ZTEPLUS_PAUSED\n",
				v6Filter:    "-N ZTEPLUS_PAUSED\n-A FORWARD -j ZTEPLUS_PAUSED\n",
				wantResidue: []string{"filter_paused", "ip6_paused"},
			},
			{
				name:        "fails_closed_when_ipv4_filter_errors",
				v4FilterErr: true,
				v6Filter:    "-P FORWARD ACCEPT\n",
				wantErr:     true,
			},
			{
				name:        "fails_closed_when_ipv6_filter_errors",
				v4Filter:    "-P FORWARD ACCEPT\n",
				v6FilterErr: true,
				wantErr:     true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				v4Body := fmt.Sprintf("printf '%%s' %s", shellQuote(tc.v4Filter))
				if tc.v4FilterErr {
					v4Body = "return 1"
				}
				v6Body := fmt.Sprintf("printf '%%s' %s", shellQuote(tc.v6Filter))
				if tc.v6FilterErr {
					v6Body = "return 1"
				}
				prefix := fmt.Sprintf(`
iptables() {
    if [ "$1" = "-t" ] && [ "$2" = "nat" ]; then
        printf -- '-P PREROUTING ACCEPT\n'
        return 0
    fi
    %s
}
ip6tables() {
    %s
}
`, v4Body, v6Body)
				tr := shEvalTransport{prefix: prefix, pathPrefix: t.TempDir()}
				got, err := checkLiteResidue(context.Background(), tr)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("expected error, got residue=%v err=nil", got)
					}
					return
				}
				if err != nil {
					t.Fatalf("checkLiteResidue unexpected err: %v", err)
				}
				if strings.Join(got, ",") != strings.Join(tc.wantResidue, ",") {
					t.Fatalf("residue = %v, want %v", got, tc.wantResidue)
				}
			})
		}
	}

	// Missing filter_paused or ip6_paused fields must fail closed.
	for _, missing := range []string{"filter_paused", "ip6_paused"} {
		t.Run("missing_"+missing+"_fails_closed", func(t *testing.T) {
			sh := newLiteFakeShell(6 * 1024)
			var lines []string
			for _, k := range requiredLiteResidueKeys {
				if k == missing {
					continue
				}
				lines = append(lines, k+"=0")
			}
			sh.residueOverride = strings.Join(lines, "\n") + "\n"
			if _, err := checkLiteResidue(context.Background(), sh); err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("expected missing field error for %s, got %v", missing, err)
			}
		})
	}

	// RestoreStandard and RestoreFull must both fail closed when either filter_paused
	// or ip6_paused lingers (preserving Lite SSH and reporting Residue + Partial=true).
	for _, tier := range []RestoreTier{RestoreStandard, RestoreFull} {
		for _, linger := range []string{"filter_paused", "ip6_paused"} {
			t.Run(string(tier)+"_fails_closed_on_"+linger, func(t *testing.T) {
				sh := newLiteFakeShell(6 * 1024)
				sh.files[LiteBinaryXZ] = []byte("lite")
				sh.files[liteDropbearXZPath] = []byte("dropbear")
				sh.files[LiteHookDir+"/start.sh"] = []byte(liteHookStartScript)
				meta, _ := json.Marshal(liteCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
				sh.files[LiteMetaPath] = meta

				var lines []string
				for _, k := range requiredLiteResidueKeys {
					v := "0"
					if k == linger {
						v = "1"
					}
					lines = append(lines, k+"="+v)
				}
				sh.residueOverride = strings.Join(lines, "\n") + "\n"

				deps := Deps{
					OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
					Probe:   func(context.Context, string, int, time.Duration) bool { return false },
					Sleep:   func(context.Context, time.Duration) error { return nil },
				}
				res, err := RestoreStock(context.Background(), Request{
					Host:      "192.168.6.1",
					WorkDir:   t.TempDir(),
					ProfileID: "e2631",
				}, deps, RestoreOptions{
					Tier:        tier,
					ConfirmFull: tier == RestoreFull,
				}, nil)
				if err != nil {
					t.Fatalf("RestoreStock(%s): %v", tier, err)
				}
				if !res.Partial || !res.SSHKept || len(res.Residue) != 1 || res.Residue[0] != linger {
					t.Fatalf("RestoreStock(%s) with lingering %s = %+v, want Partial=true SSHKept=true Residue=[%s]", tier, linger, res, linger)
				}
				if _, ok := sh.files[liteDropbearXZPath]; !ok {
					t.Fatalf("RestoreStock(%s) deleted Lite SSH despite lingering %s", tier, linger)
				}
			})
		}
	}
}
