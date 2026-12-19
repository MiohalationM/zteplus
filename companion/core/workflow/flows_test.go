package workflow

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func TestInspectFull(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh", Fields: map[string]string{"ID": "uu", "StartCMD": "/bin/sh /apps/apps/uu/start.sh"}},
	}
	env.shell.telnetCfg["Lan_Enable"] = "1"
	env.shell.telnetCfg["TS_Enable"] = "1"

	// The fake shell's TCP probes will fail (nothing listens), which is the
	// correct offline behaviour: Inspect must still return a full report.
	res, err := Inspect(context.Background(), env.req(), env.deps, env.emit())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if res.Host != "192.168.5.1" {
		t.Fatalf("host = %q", res.Host)
	}
	if !res.WebOK {
		t.Fatalf("web login failed: %s", res.WebDetail)
	}
	if res.Firmware != "V1.0.0.4B8.8000" {
		t.Fatalf("firmware = %q", res.Firmware)
	}
	if !res.SSH.Authenticated || res.SSH.User != "root" {
		t.Fatalf("ssh section = %+v", res.SSH)
	}
	if res.PluginFree != 20*MiB {
		t.Fatalf("/Plugin free = %d", res.PluginFree)
	}
	if res.BadBlocks != 0 {
		t.Fatalf("bad blocks = %d", res.BadBlocks)
	}
	if !res.Telnet.Known || !res.Telnet.LanEnabled {
		t.Fatalf("telnet fact = %+v", res.Telnet)
	}
	if len(res.Switches) != 4 {
		t.Fatalf("switches = %+v", res.Switches)
	}
	openSwitches := 0
	for _, sw := range res.Switches {
		if sw.Open {
			openSwitches++
		}
	}
	if openSwitches != 4 {
		t.Fatalf("open switches = %d, want 4", openSwitches)
	}
	if len(res.Ports) != 4 {
		t.Fatalf("ports = %+v", res.Ports)
	}
	if !env.hasEvent("检测完成") {
		t.Fatalf("no completion event: %v", env.eventTitles())
	}
}

func TestInspectWithoutPasswordOrSSH(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	req := env.req()
	req.WebPassword = ""
	res, err := Inspect(context.Background(), req, env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if res.WebOK {
		t.Fatal("web reported OK without a password")
	}
	if res.SSH.Authenticated {
		t.Fatal("ssh reported authenticated while unavailable")
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warnings")
	}
}

func TestInspectOldFirmwareWarns(t *testing.T) {
	env := newTestEnv(t)
	env.web.deviceInfo.Firmware = "V1.0.0.3B7.8000"
	env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.3B7.8000\n"}
	res, err := Inspect(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "低于支持基线") {
			found = true
		}
	}
	if !found {
		t.Fatalf("old firmware was not flagged: %v", res.Warnings)
	}
}

func TestInspectRejectsUnknownProfile(t *testing.T) {
	env := newTestEnv(t)
	req := env.req()
	req.ProfileID = "nope"
	if _, err := Inspect(context.Background(), req, env.deps, nil); err == nil {
		t.Fatal("Inspect accepted an unknown profile")
	}
}

func TestInspectAutoDetectsSR7410Profile(t *testing.T) {
	env := newTestEnv(t)
	env.web.deviceInfo.Model = "ZXSLC SR7410"
	env.web.deviceInfo.Firmware = "V1.0.0.7B4.8000"
	env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.7B4.8000\n"}
	env.shell.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type       : SR7410\n"}

	req := env.req()
	req.ProfileID = ""
	res, err := Inspect(context.Background(), req, env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect(sr7410): %v", err)
	}
	if res.ProfileID != "sr7410" {
		t.Fatalf("ProfileID = %q, want sr7410", res.ProfileID)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "低于支持基线") {
			t.Fatalf("unexpected firmware warning on 7B4.8000: %v", res.Warnings)
		}
	}

	// Below SR7410's 7B4 baseline must trigger a warning even though it's >= BE5100's 4B8.
	env.web.deviceInfo.Firmware = "V1.0.0.6B1.8000"
	env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.6B1.8000\n"}
	resOld, err := Inspect(context.Background(), req, env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect(sr7410 old): %v", err)
	}
	if resOld.ProfileID != "sr7410" {
		t.Fatalf("ProfileID = %q, want sr7410", resOld.ProfileID)
	}
	warned := false
	for _, w := range resOld.Warnings {
		if strings.Contains(w, "V1.0.0.7B4.8000") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected SR7410 baseline warning for 6B1, got warnings: %v", resOld.Warnings)
	}

	// Verify embedded Dropbear launcher includes /kmodule/lib:/lib for both BE5100 and SR7410.
	if !strings.Contains(ssh32StartScript, "--library-path /kmodule/lib:/lib") {
		t.Fatal("ssh32StartScript missing dual library path /kmodule/lib:/lib")
	}
}

func TestBackupStockWritesVerifiedBackup(t *testing.T) {
	env := newTestEnv(t)
	res, err := BackupStock(context.Background(), env.req(), env.deps, env.emit())
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	if !res.Verified {
		t.Fatal("backup not verified")
	}
	if res.Bytes != len(env.configBin) {
		t.Fatalf("backup size = %d, want %d", res.Bytes, len(env.configBin))
	}
	if res.XMLBytes == 0 {
		t.Fatal("xml size not recorded")
	}
	data, err := os.ReadFile(res.ConfigPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(data, env.configBin) {
		t.Fatal("backup contents differ from the download")
	}
	if err := VerifyManifest(res.Dir); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if res.DevicePath == "" {
		t.Fatal("device.json was not written even though SSH was available")
	}
	if _, err := os.Stat(res.DevicePath); err != nil {
		t.Fatalf("device.json missing: %v", err)
	}
	// The manifest must record both files.
	raw, _ := os.ReadFile(filepath.Join(res.Dir, "manifest.json"))
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	if len(m.Files) != 2 {
		t.Fatalf("manifest files = %+v", m.Files)
	}
}

func TestBackupStockRequiresPassword(t *testing.T) {
	env := newTestEnv(t)
	req := env.req()
	req.WebPassword = ""
	if _, err := BackupStock(context.Background(), req, env.deps, nil); err == nil {
		t.Fatal("BackupStock accepted an empty password")
	}
}

func TestBackupStockRejectsUndecodableConfig(t *testing.T) {
	env := newTestEnv(t)
	env.web.configBlob = []byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4, 1, 2, 3, 4}
	if _, err := BackupStock(context.Background(), env.req(), env.deps, nil); err == nil {
		t.Fatal("BackupStock accepted an undecodable container")
	}
}

func TestBackupStockNeverReusesADirectory(t *testing.T) {
	env := newTestEnv(t)
	// The clock is frozen, so both calls want the same directory name.
	first, err := BackupStock(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	second, err := BackupStock(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("second backup: %v", err)
	}
	if first.Dir == second.Dir {
		t.Fatalf("BackupStock reused the directory %s", first.Dir)
	}
	// Both backups must survive intact.
	for _, dir := range []string{first.Dir, second.Dir} {
		if err := VerifyManifest(dir); err != nil {
			t.Fatalf("backup %s is not intact: %v", dir, err)
		}
	}
}

func TestSetTelnetOverSSHIsInstant(t *testing.T) {
	env := newTestEnv(t)
	res, err := SetTelnet(context.Background(), env.req(), env.deps, true, env.emit())
	if err != nil {
		t.Fatalf("SetTelnet: %v", err)
	}
	if res.Path != "sendcmd" {
		t.Fatalf("path = %q, want sendcmd", res.Path)
	}
	if res.Rebooted {
		t.Fatal("the SSH path must not reboot")
	}
	if env.web.rebootWaited != 0 {
		t.Fatal("the SSH path must not call WaitForReboot")
	}
	if !env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 1") {
		t.Fatal("TS_Enable was not set")
	}
	if !env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1") {
		t.Fatal("Lan_Enable was not set")
	}
	if !env.shell.wroteCommand("sendcmd 1 DB save") {
		t.Fatal("the database was not saved")
	}
	// A write path must never take a backup silently without the web password,
	// and here it never needed one at all.
	if env.shell.telnetCfg["TS_Enable"] != "1" {
		t.Fatalf("final TS_Enable = %q", env.shell.telnetCfg["TS_Enable"])
	}
}

func TestSetTelnetOverSSHDisable(t *testing.T) {
	env := newTestEnv(t)
	env.shell.telnetCfg["TS_Enable"] = "1"
	env.shell.telnetCfg["Lan_Enable"] = "1"
	res, err := SetTelnet(context.Background(), env.req(), env.deps, false, env.emit())
	if err != nil {
		t.Fatalf("SetTelnet(disable): %v", err)
	}
	if res.Path != "sendcmd" {
		t.Fatalf("path = %q", res.Path)
	}
	if env.shell.telnetCfg["TS_Enable"] != "0" || env.shell.telnetCfg["Lan_Enable"] != "0" {
		t.Fatalf("telnet not disabled: %+v", env.shell.telnetCfg)
	}
}

func TestSetTelnetWebPathBacksUpFirst(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false // force the config.bin path

	res, err := SetTelnet(context.Background(), env.req(), env.deps, true, env.emit())
	if err != nil {
		t.Fatalf("SetTelnet: %v", err)
	}
	if res.Path != "config.bin" {
		t.Fatalf("path = %q, want config.bin", res.Path)
	}
	if res.BackupDir == "" {
		t.Fatal("no backup was recorded")
	}
	if _, err := os.Stat(filepath.Join(res.BackupDir, "config.bin")); err != nil {
		t.Fatalf("backup config.bin missing: %v", err)
	}
	if !res.Rebooted {
		t.Fatal("the config.bin path must reboot")
	}
	if res.TelnetPassword == "" {
		t.Fatal("no telnet password was generated")
	}
	if len(env.web.uploaded) != 1 {
		t.Fatalf("uploads = %d", len(env.web.uploaded))
	}
	// The uploaded blob must decode to an enabled, LAN-accessible config.
	container, err := ztecfg.DecodeAuto(env.web.uploaded[0])
	if err != nil {
		t.Fatalf("decode uploaded config: %v", err)
	}
	st, err := ztecfg.InspectTelnet(container.XML)
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.LANAccessible() {
		t.Fatalf("uploaded config is not LAN-accessible: %+v", st)
	}
	if !st.PasswordSet {
		t.Fatal("uploaded config has no telnet password")
	}
	if !env.hasEvent("冷备已保存") {
		t.Fatalf("no backup event: %v", env.eventTitles())
	}
}

func TestSetTelnetWebPathRequiresPassword(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	req := env.req()
	req.WebPassword = ""
	if _, err := SetTelnet(context.Background(), req, env.deps, true, nil); err == nil {
		t.Fatal("SetTelnet succeeded without a web password")
	}
}

func TestSetTelnetBackupFailureAbortsBeforeWrite(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	env.web.downloadErr = errors.New("network down")
	if _, err := SetTelnet(context.Background(), env.req(), env.deps, true, nil); err == nil {
		t.Fatal("SetTelnet continued after a failed backup")
	}
	if len(env.web.uploaded) != 0 {
		t.Fatal("SetTelnet uploaded a config without a backup")
	}
}

func TestSetTelnetUploadRejectionPropagates(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	env.web.uploadErr = errors.New("IF_ERRORID=3")
	_, err := SetTelnet(context.Background(), env.req(), env.deps, true, nil)
	if err == nil {
		t.Fatal("SetTelnet ignored an upload rejection")
	}
	if !strings.Contains(err.Error(), "导入配置备份被拒绝") {
		t.Fatalf("error = %v", err)
	}
}

// writeSSH32Fixture places a fake dropbear tree so SetupSSH can run offline.
func writeSSH32Fixture(t *testing.T, dir string) string {
	t.Helper()
	tree := filepath.Join(dir, "ssh32")
	if err := os.MkdirAll(filepath.Join(tree, "dbd"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"dropbear":      []byte("\x7fELF fake dropbear"),
		"libc.so.6":     []byte("\x7fELF fake libc"),
		"ld-linux.so.3": []byte("\x7fELF fake loader"),
		"start.sh":      []byte(ssh32StartScript),
		"stop.sh":       []byte(ssh32StopScript),
		"host_ed25519":  []byte("host key placeholder"),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(tree, name), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return tree
}

func TestSetupSSHHappyPath(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())

	// The SSH probe after deployment must succeed: route it to the fake shell.
	probeCalled := false
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		if req.SSHKeyPath != "" {
			probeCalled = true
		}
		return env.shell, nil
	}
	env.deps.OpenTelnet = nil

	opts := SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}
	res, err := SetupSSH(context.Background(), env.req(), env.deps, opts, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if !res.Verified {
		t.Fatal("SSH was not verified")
	}
	if !probeCalled {
		t.Fatal("the post-deploy key probe never ran")
	}
	if res.KeyPath == "" {
		t.Fatal("no key path")
	}
	// Key file must exist with a fresh Ed25519 key.
	if _, err := os.Stat(res.KeyPath); err != nil {
		t.Fatalf("key file missing: %v", err)
	}
	info, _ := os.Stat(res.KeyPath)
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("key file is group/world readable: %v", info.Mode().Perm())
	}
	// The authorized_keys file must contain exactly the public key.
	auth, ok := env.shell.files[SSH32Dir+"/dbd/authorized_keys"]
	if !ok {
		t.Fatal("authorized_keys was not uploaded")
	}
	line := strings.TrimSpace(string(auth))
	if !strings.HasPrefix(line, "ssh-ed25519 ") || strings.Count(line, "\n") != 0 {
		t.Fatalf("authorized_keys = %q", line)
	}
	if strings.Contains(line, "zteplus-companion") {
		t.Fatalf("authorized_keys kept the comment: %q", line)
	}
	// The PluginInfo row must be registered with the expected StartCMD.
	if res.PluginInfoRow < 0 {
		t.Fatal("no PluginInfo row was registered")
	}
	row := findPluginRow(env.shell.pluginRows, "ssh32")
	if row == nil {
		t.Fatal("ssh32 row missing")
	}
	if row.StartCMD != ExpectedStartCMD("ssh32") {
		t.Fatalf("StartCMD = %q", row.StartCMD)
	}
	if row.Fields["StartMode"] != "1" || row.Fields["Enable"] != "1" {
		t.Fatalf("row fields = %+v", row.Fields)
	}
	// Upgrade switches must all be closed.
	for _, sw := range UpgradeSwitches {
		key := sw[0] + "." + sw[2]
		value, ok := env.shell.switches[key]
		if !ok {
			continue
		}
		if value != "0" {
			t.Fatalf("%s = %q, want 0", key, value)
		}
	}
	if len(res.UpgradeSwitches) != 4 {
		t.Fatalf("locked switches = %v", res.UpgradeSwitches)
	}
	// Telnet must be closed only after verification.
	if !res.TelnetClosed {
		t.Fatal("plaintext telnet was not closed")
	}
	if env.shell.telnetCfg["TS_Enable"] != "0" {
		t.Fatalf("TS_Enable = %q", env.shell.telnetCfg["TS_Enable"])
	}
	verifyIdx := env.shell.commandIndex("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0")
	if verifyIdx < 0 {
		t.Fatal("the telnet close command never ran")
	}
	if !env.hasEvent("SSH 登录验证通过") {
		t.Fatalf("no verification event: %v", env.eventTitles())
	}
}

func TestSetupSSHKeepsTelnetWhenAsked(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	res, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: false, KeepTelnet: true}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if !res.TelnetKept {
		t.Fatal("TelnetKept not set")
	}
	if res.TelnetClosed {
		t.Fatal("telnet was closed despite KeepTelnet")
	}
	if len(res.UpgradeSwitches) != 0 {
		t.Fatalf("switches were locked despite LockUpgrade=false: %v", res.UpgradeSwitches)
	}
}

func TestSetupSSHRefusesToCloseTelnetWhenProbeFails(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())

	calls := 0
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		calls++
		if calls > 1 {
			// The post-deploy probe fails.
			return nil, errors.New("permission denied (publickey)")
		}
		return env.shell, nil
	}
	// A working Telnet transport keeps the flow on the happy write path so the
	// only failure is the SSH probe itself.
	env.telnetOK = true
	env.shell.telnetCfg["TS_Enable"] = "1"
	env.shell.telnetCfg["Lan_Enable"] = "1"

	_, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, env.emit())
	if err == nil {
		t.Fatal("SetupSSH succeeded despite a failed SSH probe")
	}
	if !errors.Is(err, ErrSSHNotVerified) {
		t.Fatalf("error = %v, want ErrSSHNotVerified", err)
	}
	// Red line 5: Telnet must still be on.
	if env.shell.telnetCfg["TS_Enable"] != "1" {
		t.Fatalf("telnet was closed without a verified SSH: %+v", env.shell.telnetCfg)
	}
	if env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") {
		t.Fatal("the telnet close command ran without a verified SSH")
	}
	// No PluginInfo row may be created either.
	if findPluginRow(env.shell.pluginRows, "ssh32") != nil {
		t.Fatal("an ssh32 row was registered despite the failed probe")
	}
}

func TestSetupSSHBackupBeforeAnyWrite(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	res, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if res.BackupDir == "" {
		t.Fatal("no backup directory recorded")
	}
	if _, err := os.Stat(filepath.Join(res.BackupDir, "manifest.sha256")); err != nil {
		t.Fatalf("backup manifest missing: %v", err)
	}
	// The backup must be written before the first remote upload.
	if len(env.shell.uploads) == 0 {
		t.Fatal("no uploads happened")
	}
	if env.web.uploaded != nil {
		t.Fatal("the web client uploaded something unexpectedly")
	}
}

func TestSetupSSHBootstrapsTelnetWhenNothingWorks(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.telnetOK = true

	state := "down"
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		if state == "down" && req.SSHKeyPath == "" {
			return nil, errors.New("ssh down")
		}
		return env.shell, nil
	}
	// Simulate the web Telnet unlock flipping the device to "telnet up".
	origNewWeb := env.deps.NewWeb
	env.deps.NewWeb = func(req Request) WebAPI {
		state = "telnet"
		return origNewWeb(req)
	}

	res, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if !res.Verified {
		t.Fatal("SSH not verified after the telnet bootstrap")
	}
	if !env.hasEvent("先开启 LAN Telnet") && !env.hasEvent("Telnet") {
		t.Fatalf("the telnet bootstrap was not announced: %v", env.eventTitles())
	}
}

func TestSetupSSHRejectsMissingDropbear(t *testing.T) {
	env := newTestEnv(t)
	_, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: filepath.Join(t.TempDir(), "nope")}, nil)
	if err == nil {
		t.Fatal("SetupSSH accepted a missing dropbear path")
	}
	if !strings.Contains(err.Error(), "dropbear") {
		t.Fatalf("error = %v", err)
	}
}

func TestSetupSSHPreservesExistingTreeOnFailure(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	// Pretend /Plugin/ssh32 already exists on the device.
	env.shell.files[SSH32Dir+"/dropbear"] = []byte("old dropbear")
	env.shell.files[SSH32Dir+"/start.sh"] = []byte("old start")
	env.shell.commands["test -d "+SSH32Dir+" && echo yes || echo no"] = fakeResult{stdout: "yes\n"}
	// Telnet works, so the write path is available; only the post-deploy SSH
	// probe is made to fail.
	env.telnetOK = true

	calls := 0
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("probe failed")
		}
		return env.shell, nil
	}
	_, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree}, nil)
	if err == nil {
		t.Fatal("expected a probe failure")
	}
	if !env.shell.wroteCommand("/tmp/zteplus-ssh32.prev") {
		t.Fatalf("the pre-existing tree was not saved to tmpfs; commands=%v", env.shell.seen)
	}
	if !env.shell.wroteCommand("mv /tmp/zteplus-ssh32.prev") {
		t.Fatalf("the pre-existing tree was not restored; commands=%v", env.shell.seen)
	}
}

func TestSetupSSHRefusesDriftedExistingRow(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.shell.pluginRows = []PluginInfoRow{{
		Row: 4, ID: "ssh32", StartCMD: "/bin/sh /somebody/else/start.sh",
		Fields: map[string]string{"ID": "ssh32", "StartCMD": "/bin/sh /somebody/else/start.sh"},
	}}
	_, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree}, nil)
	if err == nil {
		t.Fatal("SetupSSH accepted a drifted ssh32 row")
	}
	if !strings.Contains(err.Error(), "StartCMD") {
		t.Fatalf("error = %v", err)
	}
}

func TestSetupSSHNeverTouchesStockRows(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh", Fields: map[string]string{"ID": "uu", "StartCMD": "/bin/sh /apps/apps/uu/start.sh"}},
		{Row: 1, ID: "wanchen", StartCMD: "/bin/sh /apps/apps/wanchen/start.sh", Fields: map[string]string{"ID": "wanchen", "StartCMD": "/bin/sh /apps/apps/wanchen/start.sh"}},
	}
	before := len(env.shell.pluginRows)
	if _, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, nil); err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if len(env.shell.pluginRows) != before+1 {
		t.Fatalf("rows went from %d to %d, want exactly one added", before, len(env.shell.pluginRows))
	}
	for _, id := range StockPluginIDs {
		row := findPluginRow(env.shell.pluginRows, id)
		if row == nil {
			t.Fatalf("vendor row %s disappeared", id)
		}
		if row.StartCMD != "/bin/sh /apps/apps/"+id+"/start.sh" {
			t.Fatalf("vendor row %s drifted: %q", id, row.StartCMD)
		}
	}
}

// installFixtures prepares a local zteplus.xz / meow-rs.xz pair.
func installFixtures(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	daemon := filepath.Join(dir, "zteplus.xz")
	core := filepath.Join(dir, "meow-rs.xz")
	if err := os.WriteFile(daemon, []byte("\xfd7zXZ\x00fake-daemon-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(core, []byte("\xfd7zXZ\x00fake-core-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	return daemon, core
}

func TestInstallZTEPlusHappyPath(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	started := false
	httpChecked := false
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.ProbeConsoleHTTP = func(_ context.Context, _ string, port int, _ time.Duration) error {
		httpChecked = true
		return nil
	}
	env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}
	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
		CoreXZPath:    core,
		CoreName:      "meow-rs",
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus: %v", err)
	}
	if !res.Installed || !httpChecked {
		t.Fatalf("expected committed install with HTTP readiness check: res=%+v httpChecked=%v", res, httpChecked)
	}
	for _, path := range []string{DaemonXZ, DaemonSHA, CoreDir + "/meow-rs.xz", CoreDir + "/meow-rs.xz.sha256",
		ConfigPath, AppDir + "/init.sh", AppDir + "/zteplus-watchdog-cleanup.sh",
		AppDir + "/control", AppDir + "/start.sh", AppDir + "/stop.sh", RemoteRecordPath} {
		if !env.shell.has(path) {
			t.Fatalf("%s was not present after committed install", path)
		}
	}
	if findPluginRow(env.shell.pluginRows, "zteplus") == nil {
		t.Fatal("zteplus PluginInfo row was not registered")
	}
	for p := range env.shell.files {
		if strings.Contains(p, ".install-bak-") {
			t.Fatalf("leftover rollback backup after commit: %s", p)
		}
	}
}

func TestInstallZTEPlusRejectsInsufficientFlash(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	env.shell.freeBytes = 4 * MiB
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core, CoreName: "meow-rs",
	}, nil)
	if err == nil {
		t.Fatal("InstallZTEPlus ignored the flash floor")
	}
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("error = %v, want ErrFlashFloor", err)
	}
	if env.shell.has(DaemonXZ) {
		t.Fatal("a package was uploaded despite the budget failure")
	}
}

func TestInstallZTEPlusRejectsBadBlocks(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	env.shell.badBlocks = 1
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "坏块") {
		t.Fatalf("error = %v, want a bad-block rejection", err)
	}
}

func TestInstallZTEPlusRejectsOldFirmware(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.3B7.8000\n"}
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "固件") {
		t.Fatalf("error = %v, want a firmware rejection", err)
	}
}

func TestInstallZTEPlusRequiresSSH(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	daemon, core := installFixtures(t)
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "SSH") {
		t.Fatalf("error = %v, want an SSH requirement", err)
	}
}

func TestInstallZTEPlusBackupBeforeWrite(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	env.shell.freeBytes = 1 * MiB // force an early budget abort
	if _, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core,
	}, nil); err == nil {
		t.Fatal("expected a budget rejection")
	}
	// Even on abort, the cold backup must exist.
	entries, err := os.ReadDir(filepath.Join(env.workDir, "backups"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no backup directory was created: %v", err)
	}
	if len(env.shell.uploads) != 0 {
		t.Fatalf("uploads happened despite the abort: %v", env.shell.uploads)
	}
}

func TestInstallZTEPlusRequiresArtifacts(t *testing.T) {
	env := newTestEnv(t)
	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{}, nil)
	if err == nil || !strings.Contains(err.Error(), "缺少") {
		t.Fatalf("error = %v", err)
	}
}

func TestInstallZTEPlusOnlineManifest(t *testing.T) {
	env := newTestEnv(t)
	daemonSHA := strings.Repeat("a", 64)
	coreSHA := strings.Repeat("b", 64)
	manifest := `{"version":"0.4.0","files":[
		{"name":"zteplus.xz","kind":"zteplus","sha256":"` + daemonSHA + `","url":"https://example/zteplus.xz"},
		{"name":"meow-rs.xz","kind":"core","sha256":"` + coreSHA + `","url":"https://example/meow-rs.xz"}]}`
	env.deps.DownloadArtifact = func(ctx context.Context, url, wantSHA string) ([]byte, error) {
		switch {
		case strings.HasSuffix(url, "manifest.json"):
			return []byte(manifest), nil
		case strings.HasSuffix(url, "zteplus.xz"):
			if wantSHA != daemonSHA {
				return nil, errors.New("wrong digest pin")
			}
			return []byte("\xfd7zXZ\x00daemon"), nil
		case strings.HasSuffix(url, "meow-rs.xz"):
			if wantSHA != coreSHA {
				return nil, errors.New("wrong digest pin")
			}
			return []byte("\xfd7zXZ\x00core"), nil
		}
		return nil, errors.New("unexpected url")
	}
	// Console comes up once start.sh runs so the online manifest install commits.
	started := false
	env.deps.Probe = func(ctx context.Context, host string, port int, timeout time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}
	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ManifestURL: "https://example/manifest.json",
	}, nil)
	if err != nil {
		t.Fatalf("InstallZTEPlus(online manifest): %v", err)
	}
	if !res.Installed || res.Version != "0.4.0" {
		t.Fatalf("unexpected install result: %+v", res)
	}
	if !env.shell.has(DaemonXZ) || !env.shell.has(CoreDir+"/meow-rs.xz") {
		t.Fatal("online artifacts were not uploaded")
	}
	if !strings.Contains(string(env.shell.files[AppDir+"/control"]), "Version: 0.4.0\n") {
		t.Fatalf("control file did not record manifest version: %q", string(env.shell.files[AppDir+"/control"]))
	}
}

func TestInstallZTEPlusOptionalCoreStandaloneManifest(t *testing.T) {
	env := newTestEnv(t)
	// Tight flash (7 MiB) cannot fit meow-rs, but fits standalone daemon-only.
	env.shell.freeBytes = 7 * MiB
	daemonSHA := strings.Repeat("a", 64)
	manifest := `{"version":"0.5.2","url":"https://example/zteplus.xz","sha256":"` + daemonSHA + `"}`
	env.deps.DownloadArtifact = func(ctx context.Context, url, wantSHA string) ([]byte, error) {
		switch {
		case strings.HasSuffix(url, "manifest.json"):
			return []byte(manifest), nil
		case strings.HasSuffix(url, "zteplus.xz"):
			if wantSHA != daemonSHA {
				return nil, errors.New("wrong digest pin")
			}
			return []byte("\xfd7zXZ\x00daemon"), nil
		}
		return nil, errors.New("unexpected url: " + url)
	}
	// Console starts listening only after start.sh executes.
	started := false
	env.deps.Probe = func(ctx context.Context, host string, port int, timeout time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}

	req := env.req()
	req.Host = "192.168.10.1"
	res, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
		ManifestURL: "https://example/manifest.json",
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus standalone: %v", err)
	}
	if !res.Installed || res.Version != "0.5.2" {
		t.Fatalf("res = %+v, want Installed=true Version=0.5.2", res)
	}
	if !env.shell.has(DaemonXZ) {
		t.Fatal("daemon was not uploaded")
	}
	if env.shell.has(CoreDir+"/meow-rs.xz") || env.shell.has(CoreDir+"/meow-rs.xz.sha256") {
		t.Fatal("core artifacts should be skipped in standalone mode")
	}
	if !env.hasEvent("独立模式") {
		t.Fatalf("expected standalone mode info event, got %v", env.eventTitles())
	}
	var cfg map[string]any
	if err := json.Unmarshal(env.shell.files[ConfigPath], &cfg); err != nil {
		t.Fatalf("config.json: %v", err)
	}
	proxy := cfg["proxy"].(map[string]any)
	dp := cfg["dataplane"].(map[string]any)
	if proxy["mode"] != "bypass" {
		t.Fatalf("proxy.mode = %v, want bypass", proxy["mode"])
	}
	if proxy["bind_address"] != "192.168.10.1" || dp["lan_cidr"] != "192.168.10.0/24" {
		t.Fatalf("bind/cidr = %v / %v", proxy["bind_address"], dp["lan_cidr"])
	}
	if !strings.Contains(string(env.shell.files[AppDir+"/control"]), "Version: 0.5.2\n") {
		t.Fatalf("control = %q", string(env.shell.files[AppDir+"/control"]))
	}
}

func TestInstallZTEPlusOptionalCoreLocalDaemonOnly(t *testing.T) {
	env := newTestEnv(t)
	daemon, _ := installFixtures(t)
	env.shell.freeBytes = 7 * MiB
	started := false
	env.deps.Probe = func(ctx context.Context, host string, port int, timeout time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}
	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus local daemon only: %v", err)
	}
	if res.Version != "1.0.0" || env.shell.has(CoreDir+"/meow-rs.xz") {
		t.Fatalf("unexpected result: %+v hasCore=%v", res, env.shell.has(CoreDir+"/meow-rs.xz"))
	}
}

func TestInstallZTEPlusStopsRunningDaemonBeforeUpload(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	// Simulate an already-running ZTEPlus on :9099 that shuts down after pkill,
	// then starts up again only when start.sh is launched.
	consoleUp := true
	stoppedBeforeUpload := false
	env.deps.Probe = func(ctx context.Context, host string, port int, timeout time.Duration) bool {
		return port == ConsolePort && consoleUp
	}
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, "pkill") && strings.Contains(cmd, "[z]teplus") {
					consoleUp = false
				}
				if strings.Contains(cmd, "mkdir -p "+PkgDir) && !consoleUp {
					stoppedBeforeUpload = true
				}
				if strings.Contains(cmd, AppDir+"/start.sh") {
					consoleUp = true
				}
			},
		}, nil
	}
	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
		CoreXZPath:    core,
	}, env.emit())
	if err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	if !res.Installed {
		t.Fatal("expected Installed=true")
	}
	if !stoppedBeforeUpload {
		t.Fatal("old daemon was not stopped before layout/upload")
	}
	stopIdx := env.shell.commandIndex(AppDir + "/stop.sh")
	pkillIdx := env.shell.commandIndex("[i]nit")
	mkdirIdx := env.shell.commandIndex("mkdir -p " + PkgDir)
	startIdx := env.shell.commandIndex(AppDir + "/start.sh")
	if stopIdx < 0 || pkillIdx < 0 || mkdirIdx < 0 || startIdx < 0 {
		t.Fatalf("missing lifecycle commands: stop=%d pkill=%d mkdir=%d start=%d", stopIdx, pkillIdx, mkdirIdx, startIdx)
	}
	if !(stopIdx < mkdirIdx && pkillIdx < mkdirIdx && mkdirIdx < startIdx) {
		t.Fatalf("wrong reinstall order: stop=%d pkill=%d mkdir=%d start=%d", stopIdx, pkillIdx, mkdirIdx, startIdx)
	}
}

func TestRestoreStandardKeepsSSH(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh", Fields: map[string]string{"ID": "uu", "StartCMD": "/bin/sh /apps/apps/uu/start.sh"}},
		{Row: 1, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		{Row: 2, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
	}
	env.shell.files[PkgDir+"/bin/zteplus.xz"] = []byte("pkg")
	env.shell.files[SSH32Dir+"/dropbear"] = []byte("dropbear")

	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{Tier: RestoreStandard}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock: %v", err)
	}
	if !res.SSHKept {
		t.Fatal("standard tier removed SSH")
	}
	if res.TelnetClosed {
		t.Fatal("standard tier closed telnet")
	}
	if findPluginRow(env.shell.pluginRows, "zteplus") != nil {
		t.Fatal("the zteplus row survived")
	}
	if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
		t.Fatal("the ssh32 row was removed by the standard tier")
	}
	if !env.shell.wroteCommand("rm -rf " + PkgDir + " " + AppDir) {
		t.Fatal("the package directories were not removed")
	}
	if env.shell.wroteCommand("rm -rf " + SSH32Dir) {
		t.Fatal("the standard tier removed the ssh32 tree")
	}
	// Vendor rows must be intact.
	if findPluginRow(env.shell.pluginRows, "uu") == nil {
		t.Fatal("a vendor row was removed")
	}
}

func TestRestoreFullRemovesEverything(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
	}
	// Seed companion-owned SSH metadata (as created by SetupSSH/InstallZTEPlus).
	metaBytes, _ := json.Marshal(sshCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
	env.shell.files[SSHMetaPath] = metaBytes
	res, err := RestoreStock(context.Background(), env.req(), env.deps,
		RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock(full): %v", err)
	}
	if res.SSHKept {
		t.Fatal("full tier kept SSH")
	}
	if !res.TelnetClosed {
		t.Fatal("full tier did not close telnet")
	}
	if findPluginRow(env.shell.pluginRows, "zteplus") != nil || findPluginRow(env.shell.pluginRows, "ssh32") != nil {
		t.Fatalf("rows survived: %+v", env.shell.pluginRows)
	}
	if !env.shell.wroteCommand("rm -rf " + SSH32Dir + " " + SSH32AppDir) {
		t.Fatal("the ssh32 tree was not removed")
	}
	// Telnet must be closed last: after the ssh32 removal.
	sshIdx := env.shell.commandIndex("rm -rf " + SSH32Dir)
	telnetIdx := env.shell.commandIndex("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0")
	if sshIdx < 0 || telnetIdx < 0 {
		t.Fatalf("missing commands: ssh=%d telnet=%d", sshIdx, telnetIdx)
	}
	if telnetIdx < sshIdx {
		t.Fatal("telnet was closed before the rescue SSH access was removed")
	}
}

func TestRestoreFullRequiresConfirmation(t *testing.T) {
	env := newTestEnv(t)
	_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{Tier: RestoreFull}, nil)
	if err == nil {
		t.Fatal("RestoreStock(full) ran without confirmation")
	}
	if len(env.shell.uploads) != 0 || env.shell.wroteCommand("rm -rf") {
		t.Fatal("a destructive command ran before confirmation")
	}
}

func TestRestoreFullWithConfigBin(t *testing.T) {
	env := newTestEnv(t)
	dir := t.TempDir()
	binPath := filepath.Join(dir, "config.bin")
	if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: binPath,
	}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock: %v", err)
	}
	if !res.Rebooted || res.ConfigBinPath != binPath {
		t.Fatalf("result = %+v", res)
	}
	if len(env.web.uploaded) != 1 || !bytes.Equal(env.web.uploaded[0], env.configBin) {
		t.Fatal("the selected config.bin was not uploaded")
	}
}

func TestRestoreRejectsUndecodableConfigBin(t *testing.T) {
	env := newTestEnv(t)
	bad := filepath.Join(t.TempDir(), "bad.bin")
	if err := os.WriteFile(bad, []byte("not a container"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: bad,
	}, nil)
	if err == nil {
		t.Fatal("RestoreStock accepted an undecodable config.bin")
	}
}

func TestRestoreRequiresSSH(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	if _, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{Tier: RestoreStandard}, nil); err == nil {
		t.Fatal("RestoreStock ran without SSH")
	}
}

func TestRestoreRejectsUnknownTier(t *testing.T) {
	env := newTestEnv(t)
	if _, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{Tier: "nope"}, nil); err == nil {
		t.Fatal("RestoreStock accepted an unknown tier")
	}
}

func TestRestoreKeepSSHEscapeHatch(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
	}
	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, KeepSSH: true,
	}, nil)
	if err != nil {
		t.Fatalf("RestoreStock: %v", err)
	}
	if !res.SSHKept {
		t.Fatal("KeepSSH was ignored")
	}
	if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
		t.Fatal("the ssh32 row was removed despite KeepSSH")
	}
}

func TestCheckResidue(t *testing.T) {
	env := newTestEnv(t)
	residue, err := checkResidue(context.Background(), env.shell)
	if err != nil {
		t.Fatalf("checkResidue: %v", err)
	}
	if len(residue) != 0 {
		t.Fatalf("residue = %v", residue)
	}
	// Swap in a shell that reports residue. A prefix override keeps the test
	// independent of the exact command string.
	env.shell.prefixes = append([]fakePrefix{{
		prefix: "rc=0; if n=$(iptables -t nat -S",
		result: fakeResult{stdout: "iptables=2\nip6tables=0\npkg=1\napp=0\nmount=1\n"},
	}}, env.shell.prefixes...)
	residue, err = checkResidue(context.Background(), env.shell)
	if err != nil {
		t.Fatalf("checkResidue: %v", err)
	}
	if len(residue) != 3 {
		t.Fatalf("residue = %v, want 3 entries", residue)
	}
}

func TestExpectedStartCMD(t *testing.T) {
	if got := ExpectedStartCMD("zteplus"); got != "/bin/sh /apps/apps/zteplus/start.sh" {
		t.Fatalf("StartCMD = %q", got)
	}
	if got := ExpectedStopCMD("ssh32"); got != "/bin/sh /apps/apps/ssh32/stop.sh" {
		t.Fatalf("StopCMD = %q", got)
	}
}

func TestSSHKeyIsReused(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	if _, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree}, nil); err != nil {
		t.Fatalf("first SetupSSH: %v", err)
	}
	keyPath := filepath.Join(env.workDir, "keys", "zteplus_ed25519")
	first, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// A second run must reuse the same key.
	if _, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree}, nil); err != nil {
		t.Fatalf("second SetupSSH: %v", err)
	}
	second, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the key was regenerated instead of reused")
	}
	// ForceKey must regenerate.
	if _, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, ForceKey: true}, nil); err != nil {
		t.Fatalf("forced SetupSSH: %v", err)
	}
	third, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(second, third) {
		t.Fatal("ForceKey did not regenerate the key")
	}
}

func TestLoadDropbearTreeRejectsBareDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadDropbearTree(dir); err == nil {
		t.Fatal("loadDropbearTree accepted an empty directory")
	}
	if _, err := loadDropbearTree(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("loadDropbearTree accepted a missing path")
	}
	// A single binary is accepted and gets the lifecycle scripts.
	bin := filepath.Join(dir, "dropbear")
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	files, err := loadDropbearTree(bin)
	if err != nil {
		t.Fatalf("loadDropbearTree(binary): %v", err)
	}
	names := map[string]bool{}
	for _, f := range files {
		names[f.Name] = true
	}
	if !names["dropbear"] || !names["start.sh"] || !names["stop.sh"] {
		t.Fatalf("files = %v", names)
	}
}

func TestUnpackDropbearBundle(t *testing.T) {
	files, err := unpackDropbearBundle([]byte("\x7fELF rest of a binary"))
	if err != nil {
		t.Fatalf("unpackDropbearBundle(ELF): %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("files = %d", len(files))
	}
	if _, err := unpackDropbearBundle([]byte("garbage")); err == nil {
		t.Fatal("unpackDropbearBundle accepted garbage")
	}

	// Build a real .tar.gz containing ssh32/dropbear ELF with /opt/etc/dropbear\x00.
	buildTarGz := func(entries map[string][]byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for name, content := range entries {
			hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	tgz := buildTarGz(map[string][]byte{
		"ssh32/README.txt": []byte("notes"),
		"ssh32/dropbear":   []byte("\x7fELF\x00/opt/etc/dropbear\x00tail"),
	})
	unpacked, err := unpackDropbearBundle(tgz)
	if err != nil {
		t.Fatalf("unpackDropbearBundle(tar.gz): %v", err)
	}
	if len(unpacked) != 3 || unpacked[0].Name != "dropbear" {
		t.Fatalf("unpacked = %+v", unpacked)
	}
	if !bytes.Contains(unpacked[0].Data, []byte("/Plugin/ssh32/dbd\x00")) {
		t.Fatalf("dropbear ELF from tar.gz was not patched: %q", unpacked[0].Data)
	}

	// loadDropbearTree also unpacks a local .tar.gz / .tgz file.
	tgzPath := filepath.Join(t.TempDir(), "dropbear.tgz")
	if err := os.WriteFile(tgzPath, tgz, 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := loadDropbearTree(tgzPath)
	if err != nil {
		t.Fatalf("loadDropbearTree(.tgz): %v", err)
	}
	if !bytes.Contains(fromFile[0].Data, []byte("/Plugin/ssh32/dbd\x00")) {
		t.Fatalf("loadDropbearTree(.tgz) did not unpack/patch dropbear")
	}

	// Reject a tar.gz with no valid dropbear ELF.
	noElfTgz := buildTarGz(map[string][]byte{
		"ssh32/dropbear": []byte("not-an-elf"),
	})
	if _, err := unpackDropbearBundle(noElfTgz); err == nil {
		t.Fatal("unpackDropbearBundle accepted tar.gz without ELF dropbear")
	}
}

func TestSetupSSHTelnetCloseFailureDoesNotClaimClosed(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.telnetOK = true

	// Initial write transport falls back to Telnet; post-deploy SSH verify succeeds.
	sshCalls := 0
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		sshCalls++
		if sshCalls == 1 {
			return nil, errors.New("ssh not up yet")
		}
		return env.shell, nil
	}
	// Make closing Telnet over SSH fail.
	env.shell.commands["sendcmd 1 DB set TelnetCfg 0 TS_Enable 0"] = fakeResult{stderr: "db busy", code: 1}

	req := env.req()
	req.TelnetPassword = "telpw"
	res, err := SetupSSH(context.Background(), req, env.deps, SetupSSHOptions{
		DropbearPath: tree,
		LockUpgrade:  false,
		KeepTelnet:   false,
	}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified")
	}
	if res.TelnetClosed {
		t.Fatal("TelnetClosed must be false when setTelnetOverSSH returned an error")
	}
	if !env.hasEvent("关闭 Telnet 失败") {
		t.Fatalf("expected telnet close warning event, got %v", env.eventTitles())
	}
}

func TestInspectDoesNotDuplicatePkgDirCheck(t *testing.T) {
	env := newTestEnv(t)
	if _, err := Inspect(context.Background(), env.req(), env.deps, nil); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	count := 0
	for _, cmd := range env.shell.seen {
		if strings.Contains(cmd, "test -e "+PkgDir) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("test -e %s ran %d times, want 1", PkgDir, count)
	}
}

func TestRestoreH4OrderingAndCompleteness(t *testing.T) {
	t.Run("full_without_config_bin", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		metaBytes, _ := json.Marshal(sshCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
		env.shell.files[SSHMetaPath] = metaBytes
		env.shell.commands["sendcmd 1 DB p PortControl 2>/dev/null"] = fakeResult{
			stdout: "<Tbl name=\"PortControl\" RowCount=\"2\">\n" +
				"<Row No=\"0\">\n<DM name=\"ServName\" val=\"HTTP\"/>\n<DM name=\"ServIPMode\" val=\"3\"/>\n</Row>\n" +
				"<Row No=\"3\">\n<DM name=\"ServName\" val=\"TELNET\"/>\n<DM name=\"ServIPMode\" val=\"1\"/>\n</Row>\n" +
				"</Tbl>\n",
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.TelnetClosed || res.SSHKept {
			t.Fatalf("unexpected restore result: %+v", res)
		}

		// 1) Process stop/kill must run BEFORE watchdog cleanup and chain purge.
		stopIdx := env.shell.commandIndex(AppDir + "/stop.sh")
		pkillIdx := env.shell.commandIndex("[m]eow-rs")
		wdIdx := env.shell.commandIndex("zteplus-watchdog-cleanup.sh")
		pausedIdx := env.shell.commandIndex("ZTEPLUS_PAUSED")
		sideStoreIdx := env.shell.commandIndex("10.7.0.1/32")
		if stopIdx < 0 || pkillIdx < 0 || wdIdx < 0 || pausedIdx < 0 || sideStoreIdx < 0 {
			t.Fatalf("missing H4 commands: stop=%d pkill=%d wd=%d paused=%d sidestore=%d",
				stopIdx, pkillIdx, wdIdx, pausedIdx, sideStoreIdx)
		}
		if !(stopIdx < wdIdx && pkillIdx < wdIdx && wdIdx < pausedIdx && wdIdx < sideStoreIdx) {
			t.Fatalf("wrong H4 ordering: stop=%d pkill=%d wd=%d paused=%d sidestore=%d",
				stopIdx, pkillIdx, wdIdx, pausedIdx, sideStoreIdx)
		}
		if !env.shell.wroteCommand("[i]nit") || !env.shell.wroteCommand("[m]ihomo-lite") {
			t.Fatal("restore did not kill init.sh and mihomo-lite")
		}
		if !env.shell.wroteCommand("ip link del sidestore") {
			t.Fatal("restore did not remove sidestore link")
		}

		// 2) Residue check must inspect nat, mangle, filter, ip6tables for ZTEPLUS_ and 10.7.0.1
		// and run BEFORE killall dropbear.
		residueIdx := env.shell.commandIndex("rc=0; if n=$(iptables -t nat -S")
		dropbearIdx := env.shell.commandIndex("killall dropbear")
		if residueIdx < 0 || dropbearIdx < 0 || residueIdx >= dropbearIdx {
			t.Fatalf("residue check must precede killall dropbear: residue=%d dropbear=%d", residueIdx, dropbearIdx)
		}
		residueCmd := env.shell.seen[residueIdx]
		for _, want := range []string{"iptables -t nat -S", "iptables -t mangle -S", "iptables -S", "ip6tables -S", "ZTEPLUS_", "10\\.7\\.0\\.1"} {
			if !strings.Contains(residueCmd, want) {
				t.Errorf("checkResidue command missing %q: %s", want, residueCmd)
			}
		}

		// 3) Full restore closes PortControl TELNET row and stops telnetd.
		if !env.shell.wroteCommand("sendcmd 1 DB set PortControl 3 ServIPMode 0") {
			t.Fatal("full restore did not close PortControl TELNET row")
		}
		if !env.shell.wroteCommand("killall telnetd") {
			t.Fatal("full restore did not stop telnetd")
		}
	})

	t.Run("full_with_config_bin_keeps_rescue_until_upload_accepted", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		metaBytes, _ := json.Marshal(sshCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
		env.shell.files[SSHMetaPath] = metaBytes
		dir := t.TempDir()
		binPath := filepath.Join(dir, "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		residueBeforeUpload := false
		sshDeletedBeforeUpload := false
		dropbearKilledBeforeUpload := false
		telnetClosedBeforeUpload := false
		origNewWeb := env.deps.NewWeb
		env.deps.NewWeb = func(req Request) WebAPI {
			return &countingWebAPI{
				inner: origNewWeb(req),
				onUpload: func() {
					residueBeforeUpload = env.shell.commandIndex("rc=0; if n=$(iptables -t nat -S") >= 0
					sshDeletedBeforeUpload = env.shell.wroteCommand("rm -rf " + SSH32Dir)
					dropbearKilledBeforeUpload = env.shell.wroteCommand("killall dropbear")
					telnetClosedBeforeUpload = env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0")
				},
			}
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.TelnetClosed || !res.Rebooted || res.SSHKept {
			t.Fatalf("unexpected restore result: %+v", res)
		}
		if !residueBeforeUpload {
			t.Fatal("residue check did not run before config.bin upload")
		}
		if sshDeletedBeforeUpload || dropbearKilledBeforeUpload || telnetClosedBeforeUpload {
			t.Fatalf("rescue channel was torn down before config.bin upload: sshDel=%v dropbear=%v telnet=%v",
				sshDeletedBeforeUpload, dropbearKilledBeforeUpload, telnetClosedBeforeUpload)
		}
		if !env.shell.wroteCommand("rm -rf " + SSH32Dir + " " + SSH32AppDir) {
			t.Fatal("ssh32 directories were not cleaned after UploadConfig succeeded")
		}
	})
}

func TestAuthorizedKeysLineMatchesKeyPair(t *testing.T) {
	kp, err := sshclient.GenerateEd25519Keypair("workflow")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	line, err := sshclient.AuthorizedKeysLine(kp.PublicKeyLine)
	if err != nil {
		t.Fatalf("AuthorizedKeysLine: %v", err)
	}
	if strings.Contains(line, "workflow") {
		t.Fatalf("authorized_keys kept the comment: %q", line)
	}
}

func TestEmbeddedDropbear(t *testing.T) {
	raw, err := EmbeddedDropbear()
	if err != nil {
		t.Fatalf("EmbeddedDropbear: %v", err)
	}
	if len(raw) != 191020 {
		t.Fatalf("EmbeddedDropbear len = %d, want 191020", len(raw))
	}
	if !isELF(raw) {
		t.Fatal("EmbeddedDropbear does not start with ELF magic")
	}
	// Verify ELF32 little-endian ARM (e_ident[4]=1, e_ident[5]=1, e_machine=40).
	if raw[4] != 1 || raw[5] != 1 || raw[18] != 40 || raw[19] != 0 {
		t.Fatalf("unexpected ELF header: class=%d data=%d machine=%d,%d", raw[4], raw[5], raw[18], raw[19])
	}
	if bytes.Contains(raw, []byte("/opt/etc/dropbear\x00")) {
		t.Fatal("EmbeddedDropbear still contains unpatched /opt/etc/dropbear\\x00")
	}
	if !bytes.Contains(raw, []byte(SSH32Dir+"/dbd\x00")) {
		t.Fatalf("EmbeddedDropbear missing patched %s/dbd\\x00 path", SSH32Dir)
	}
	if !bytes.Contains(raw, []byte("2026.94")) {
		t.Fatal("EmbeddedDropbear missing Dropbear 2026.94 version marker")
	}
}

func TestResolveDropbearFallsBackToEmbedded(t *testing.T) {
	// Run inside an empty temp directory with no local deploy/ssh32 tree.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	if err := os.Chdir(emptyDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	env := newTestEnv(t)
	files, source, err := resolveDropbear(context.Background(), env.deps, SetupSSHOptions{}, env.emit())
	if err != nil {
		t.Fatalf("resolveDropbear fallback: %v", err)
	}
	if source != "embedded:dropbear-2026.94" {
		t.Fatalf("source = %q, want embedded:dropbear-2026.94", source)
	}
	if !env.hasEvent("使用内置 Dropbear 2026.94 运行时") {
		t.Fatalf("missing embedded dropbear progress event: %v", env.eventTitles())
	}
	byName := map[string][]byte{}
	for _, f := range files {
		byName[f.Name] = f.Data
	}
	if !isELF(byName["dropbear"]) || !bytes.Contains(byName["dropbear"], []byte(SSH32Dir+"/dbd\x00")) {
		t.Fatal("embedded dropbear binary invalid or unpatched")
	}
	if len(byName["start.sh"]) == 0 || len(byName["stop.sh"]) == 0 {
		t.Fatal("embedded fallback missing start.sh or stop.sh")
	}
}

func TestSetupSSHWithEmbeddedDropbear(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	env := newTestEnv(t)
	res, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{LockUpgrade: true}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH with embedded dropbear: %v", err)
	}
	if !res.Verified || res.DropbearSource != "embedded:dropbear-2026.94" {
		t.Fatalf("unexpected SetupSSH result: %+v", res)
	}
	if !isELF(env.shell.files[SSH32Dir+"/dropbear"]) {
		t.Fatal("embedded dropbear ELF was not uploaded to /Plugin/ssh32/dropbear")
	}
	if len(env.shell.files[SSH32Dir+"/start.sh"]) == 0 || len(env.shell.files[SSH32Dir+"/stop.sh"]) == 0 {
		t.Fatal("start.sh / stop.sh were not uploaded")
	}
}

// --- Audit #01: Preserve-Config Repair vs Reset-Config + Atomic Staged Upload ---

func TestInstallZTEPlusPreserveConfigModeKeepsExistingConfigAndAds(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	origCfg := []byte(`{"auth":{"setup_complete":true,"password_hash":"keep-hash","ha_token":"keep-ha-token"},"proxy":{"dns_upstream":"1.1.1.1:53"}}` + "\n")
	origAds := []byte("custom.ad.example\n")
	env.shell.files[ConfigPath] = append([]byte(nil), origCfg...)
	env.shell.files[RulesDir+"/ads.txt"] = append([]byte(nil), origAds...)

	started := false
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}

	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
		CoreXZPath:    core,
		CoreName:      "meow-rs",
		ConfigMode:    "auto",
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus(preserve): %v", err)
	}
	if !res.ConfigPreserved {
		t.Fatal("expected ConfigPreserved=true when config.json already exists")
	}
	if res.HAToken != "" {
		t.Fatalf("HAToken must not be regenerated in preserve mode, got %q", res.HAToken)
	}
	if !bytes.Equal(env.shell.files[ConfigPath], origCfg) {
		t.Fatalf("config.json was overwritten in preserve mode: %s", string(env.shell.files[ConfigPath]))
	}
	if !bytes.Equal(env.shell.files[RulesDir+"/ads.txt"], origAds) {
		t.Fatalf("ads.txt was overwritten in preserve mode: %s", string(env.shell.files[RulesDir+"/ads.txt"]))
	}
	if env.shell.uploadedIndex(ConfigPath) >= 0 {
		t.Fatal("config.json should never be uploaded in preserve mode")
	}
	if env.shell.uploadedIndex(RulesDir+"/ads.txt") >= 0 {
		t.Fatal("ads.txt should never be uploaded when already present in preserve mode")
	}
	// Existing config.json must be backed up locally into BackupDir before changes.
	bakCfg, err := os.ReadFile(filepath.Join(res.BackupDir, "zteplus-config.json.bak"))
	if err != nil {
		t.Fatalf("zteplus-config.json.bak missing: %v", err)
	}
	if !bytes.Equal(bakCfg, origCfg) {
		t.Fatalf("zteplus-config.json.bak content mismatch")
	}
	if !env.hasEvent("检测到已有配置，按保留模式修复（原密码、订阅、DNS 与 HA 令牌保持不变）") {
		t.Fatalf("missing preserve-mode event: %v", env.eventTitles())
	}
}

func TestInstallZTEPlusResetConfigModeOverwritesWithFreshDefaults(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	origCfg := []byte(`{"auth":{"setup_complete":true,"ha_token":"old-token"}}` + "\n")
	origAds := []byte("old.ad.example\n")
	env.shell.files[ConfigPath] = append([]byte(nil), origCfg...)
	env.shell.files[RulesDir+"/ads.txt"] = append([]byte(nil), origAds...)

	started := false
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == ConsolePort && started
	}
	env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					started = true
				}
			},
		}, nil
	}

	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
		CoreXZPath:    core,
		CoreName:      "meow-rs",
		ConfigMode:    "reset",
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus(reset): %v", err)
	}
	if res.ConfigPreserved {
		t.Fatal("reset mode must not report ConfigPreserved=true")
	}
	if res.HAToken == "" || res.HAToken == "old-token" {
		t.Fatalf("reset mode did not generate fresh ha_token: %q", res.HAToken)
	}
	var cfg map[string]any
	if err := json.Unmarshal(env.shell.files[ConfigPath], &cfg); err != nil {
		t.Fatalf("parse fresh config.json: %v", err)
	}
	auth := cfg["auth"].(map[string]any)
	if auth["setup_complete"] != false || auth["ha_token"] != res.HAToken {
		t.Fatalf("unexpected reset auth section: %+v", auth)
	}
	if string(env.shell.files[RulesDir+"/ads.txt"]) != starterAdsTxt {
		t.Fatalf("reset mode did not overwrite ads.txt")
	}
	// Old config.json is still backed up locally before reset overwrites it.
	bakCfg, err := os.ReadFile(filepath.Join(res.BackupDir, "zteplus-config.json.bak"))
	if err != nil || !bytes.Equal(bakCfg, origCfg) {
		t.Fatalf("old config.json was not backed up before reset: err=%v", err)
	}
}

func TestInstallZTEPlusStagedUploadVerifiesSHA256BeforeSwap(t *testing.T) {
	env := newTestEnv(t)
	daemon, core := installFixtures(t)
	oldDaemon := []byte("\xfd7zXZ\x00previous-good-daemon")
	oldSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
	env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
	env.shell.files[DaemonSHA] = append([]byte(nil), oldSHA...)

	// Simulate on-router sha256sum mismatch on the staged .new binary.
	stagedPath := DaemonXZ + ".new"
	env.shell.prefixes = append([]fakePrefix{{
		prefix: BusyBox + " sha256sum " + shellQuote(stagedPath),
		result: fakeResult{stdout: strings.Repeat("0", 64) + "  " + stagedPath + "\n", code: 0},
	}}, env.shell.prefixes...)

	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: daemon,
		CoreXZPath:    core,
		CoreName:      "meow-rs",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}
	// Staged .new files must have been uploaded before verification, and cleaned up on failure.
	if env.shell.uploadedIndex(stagedPath) < 0 {
		t.Fatal("binary was not staged to .new before verification")
	}
	if env.shell.has(stagedPath) || env.shell.has(DaemonSHA+".new") {
		t.Fatal("staged .new files were left behind after verification failure")
	}
	// Existing active binary and sidecar must be completely untouched!
	if !bytes.Equal(env.shell.files[DaemonXZ], oldDaemon) || !bytes.Equal(env.shell.files[DaemonSHA], oldSHA) {
		t.Fatal("active daemon/sidecar were modified despite staged checksum failure")
	}
	if env.shell.wroteCommand(`if mv -f "$pn" "$p"`) {
		t.Fatal("atomic swap ran despite staged sha256 mismatch")
	}
}

// --- Audit #04A: Actual-Byte Peak Flash Budget Gate ---

func TestInstallZTEPlusActualBytesAbortWithErrFlashFloorBeforeTouchingPlugin(t *testing.T) {
	env := newTestEnv(t)
	dir := t.TempDir()
	// 12 MiB free passes PlanBudget("meow-rs", 12 MiB, 0) because estimated cost is ~8.7 MiB (leaving 3.3 MiB >= 2.5 MiB).
	env.shell.freeBytes = 12 * MiB
	// But the ACTUAL daemon binary is 10 MiB, so actualPeak > 10.4 MiB leaves < 1.6 MiB < 2.5 MiB floor!
	oversizedDaemon := filepath.Join(dir, "zteplus.xz")
	smallCore := filepath.Join(dir, "meow-rs.xz")
	bigBuf := make([]byte, 10*MiB)
	copy(bigBuf, []byte("\xfd7zXZ\x00"))
	if err := os.WriteFile(oversizedDaemon, bigBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smallCore, []byte("\xfd7zXZ\x00core"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath: oversizedDaemon,
		CoreXZPath:    smallCore,
		CoreName:      "meow-rs",
	}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("error = %v, want ErrFlashFloor", err)
	}
	if env.shell.wroteCommand(AppDir+"/stop.sh") || env.shell.wroteCommand("mkdir -p "+PkgDir) {
		t.Fatalf("InstallZTEPlus stopped daemon or mutated /Plugin before actual-byte budget check: %v", env.shell.seen)
	}
	if len(env.shell.uploads) != 0 {
		t.Fatalf("InstallZTEPlus uploaded %v despite actual-byte budget abort", env.shell.uploads)
	}
}

// --- Audit #02: RestoreStock Pre-flight Validation & Residue Rescue Protection ---

func TestRestoreFullPreflightAbortsBeforeAnyDestructiveAction(t *testing.T) {
	dir := t.TempDir()
	corruptBin := filepath.Join(dir, "corrupt.bin")
	if err := os.WriteFile(corruptBin, []byte("not-a-type4-container"), 0o600); err != nil {
		t.Fatal(err)
	}
	badXMLBlob, err := ztecfg.Encode([]byte("<DB><unclosed>"), ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode bad xml container: %v", err)
	}
	badXMLBin := filepath.Join(dir, "badxml.bin")
	if err := os.WriteFile(badXMLBin, badXMLBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	goodBin := filepath.Join(dir, "good.bin")
	if err := os.WriteFile(goodBin, newStockConfig(t), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		binPath  string
		password string
	}{
		{"missing_config_bin_path", "", "admin-pw"},
		{"corrupt_config_bin", corruptBin, "admin-pw"},
		{"malformed_xml_in_config_bin", badXMLBin, "admin-pw"},
		{"empty_web_password", goodBin, ""},
		{"wrong_web_password", goodBin, "wrong-password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.shell.pluginRows = []PluginInfoRow{
				{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
				{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
			}
			req := env.req()
			req.WebPassword = tc.password
			_, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{
				Tier:             RestoreFull,
				ConfirmFull:      true,
				RestoreConfigBin: true,
				ConfigBinPath:    tc.binPath,
			}, nil)
			if err == nil {
				t.Fatalf("%s: expected preflight error", tc.name)
			}
			if len(env.shell.seen) != 0 {
				t.Fatalf("%s: shell commands executed before preflight failed: %v", tc.name, env.shell.seen)
			}
			if findPluginRow(env.shell.pluginRows, "ssh32") == nil || findPluginRow(env.shell.pluginRows, "zteplus") == nil {
				t.Fatalf("%s: PluginInfo rows were altered despite preflight failure", tc.name)
			}
		})
	}
}

func TestRestoreFullResidueKeepsRescueSSHAndTelnetOpen(t *testing.T) {
	cases := []struct {
		name   string
		result fakeResult
	}{
		{"residue_present", fakeResult{stdout: "iptables=1\nip6tables=0\npkg=1\napp=0\nmount=0\n", code: 0}},
		{"residue_check_failed", fakeResult{stderr: "cmd error", code: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.shell.pluginRows = []PluginInfoRow{
				{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
				{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
			}
			metaBytes, _ := json.Marshal(sshCompanionMeta{SchemaVersion: 1, PreExistingSSH: false})
			env.shell.files[SSHMetaPath] = metaBytes
			env.shell.telnetCfg["TS_Enable"] = "1"
			env.shell.prefixes = append([]fakePrefix{{
				prefix: "rc=0; if n=$(iptables -t nat -S",
				result: tc.result,
			}}, env.shell.prefixes...)

			res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
				Tier:        RestoreFull,
				ConfirmFull: true,
			}, env.emit())
			if err == nil {
				t.Fatalf("%s: expected error when residue/check failed", tc.name)
			}
			if res == nil || !res.SSHKept || !res.Partial || res.TelnetClosed {
				t.Fatalf("%s: unexpected result = %+v, want SSHKept=true Partial=true TelnetClosed=false", tc.name, res)
			}
			if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
				t.Fatalf("%s: ssh32 PluginInfo row was deleted despite residue", tc.name)
			}
			if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
				t.Fatalf("%s: SSH rescue channel was torn down despite residue", tc.name)
			}
			if env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") {
				t.Fatalf("%s: Telnet was closed despite residue", tc.name)
			}
		})
	}
}

func TestRestoreFullTelnetCloseFailureDoesNotClaimClosed(t *testing.T) {
	env := newTestEnv(t)
	env.shell.commands["sendcmd 1 DB save && sync"] = fakeResult{stderr: "db locked", code: 1}
	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier:        RestoreFull,
		ConfirmFull: true,
	}, env.emit())
	if err == nil {
		t.Fatal("expected error when DB save failed during Telnet close")
	}
	if res == nil || res.TelnetClosed || !res.Partial {
		t.Fatalf("unexpected result: %+v, want TelnetClosed=false Partial=true", res)
	}
}

// --- Audit #03: Exact SideStore Firewall Rule Cleanup ---

func TestRestoreSideStoreCleanupRestrictsByInterfacesAndAccept(t *testing.T) {
	cmd := sideStoreCleanupCommand()
	// Must NOT use the overly broad substring match on 10.7.0.1/32 alone.
	if strings.Contains(cmd, `grep -F -- "10.7.0.1/32"`) {
		t.Fatalf("sideStoreCleanupCommand still uses overly broad grep: %s", cmd)
	}
	for _, want := range []string{
		`grep -Fx -- "-A FORWARD $spec"`,
		`-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT`,
		`-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT`,
		`-i br0 -o sidestore -d 10.7.0.1/32 -j ACCEPT`,
		`-i sidestore -o br0 -s 10.7.0.1/32 -j ACCEPT`,
		`--ctstate RELATED,ESTABLISHED -j ACCEPT`,
		`--state RELATED,ESTABLISHED -j ACCEPT`,
		`ip link del sidestore`,
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("sideStoreCleanupCommand missing %q:\n%s", want, cmd)
		}
	}
	// Every spec in the command must include BOTH br0 and sidestore and -j ACCEPT.
	specSection := cmd[strings.Index(cmd, "for spec in ")+len("for spec in ") : strings.Index(cmd, "; do ")]
	for _, spec := range shellArgs(specSection) {
		if !strings.Contains(spec, "br0") || !strings.Contains(spec, "sidestore") ||
			!strings.Contains(spec, "10.7.0.1/32") || !strings.HasSuffix(spec, "-j ACCEPT") {
			t.Fatalf("spec %q is not strictly scoped to br0 + sidestore + 10.7.0.1/32 + -j ACCEPT", spec)
		}
	}
}

// --- Audit #07: Safe SSH Key Rotation & Non-Destructive authorized_keys Merge ---

func TestLoadOrCreateKeyRenameFailureNeverDeletesExistingKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "zteplus_ed25519")
	kp, err := sshclient.GenerateEd25519Keypair("original")
	if err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(keyPath, kp.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}

	origRename := renameFile
	renameFile = func(_, _ string) error { return errors.New("simulated EACCES") }
	t.Cleanup(func() { renameFile = origRename })

	if _, _, err := loadOrCreateKey(keyPath, true); err == nil {
		t.Fatal("loadOrCreateKey succeeded despite rename failure")
	}
	after, readErr := os.ReadFile(keyPath)
	if readErr != nil {
		t.Fatalf("existing key was deleted after rename failure: %v", readErr)
	}
	if !bytes.Equal(after, kp.PrivateKeyPEM) {
		t.Fatal("existing key bytes were altered after rename failure")
	}
}

func TestSetupSSHForceKeyKeepsOldKeyOnProbeFailure(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	res1, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil)
	if err != nil {
		t.Fatalf("first SetupSSH: %v", err)
	}
	origKeyBytes, err := os.ReadFile(res1.KeyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Second run with ForceKey=true where the post-deploy probe for the pending key fails.
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		if strings.Contains(req.SSHKeyPath, ".pending-") {
			return nil, errors.New("router rejected pending key")
		}
		return env.shell, nil
	}
	_, err = SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath: tree,
		ForceKey:     true,
	}, nil)
	if !errors.Is(err, ErrSSHNotVerified) {
		t.Fatalf("err = %v, want ErrSSHNotVerified", err)
	}
	afterBytes, err := os.ReadFile(res1.KeyPath)
	if err != nil || !bytes.Equal(afterBytes, origKeyBytes) {
		t.Fatalf("old key was lost or overwritten after failed ForceKey probe: err=%v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(res1.KeyPath))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".pending-") {
			t.Fatalf("pending temp key was left behind: %s", e.Name())
		}
	}
}

func TestSetupSSHMergesAndDeduplicatesAuthorizedKeys(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())

	otherKP, err := sshclient.GenerateEd25519Keypair("other-laptop")
	if err != nil {
		t.Fatal(err)
	}
	otherLine, err := sshclient.AuthorizedKeysLine(otherKP.PublicKeyLine)
	if err != nil {
		t.Fatal(err)
	}
	authPath := SSH32Dir + "/dbd/authorized_keys"
	env.shell.files[authPath] = []byte("# existing laptop\n" + otherLine + "\n\nnot-a-valid-key\n")

	res1, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil)
	if err != nil {
		t.Fatalf("first SetupSSH: %v", err)
	}
	newLine, _ := sshclient.AuthorizedKeysLine(res1.PublicKey)
	lines1 := nonEmptyLines(string(env.shell.files[authPath]))
	if len(lines1) != 2 || lines1[0] != otherLine || lines1[1] != newLine {
		t.Fatalf("authorized_keys after merge = %q, want [%q, %q]", lines1, otherLine, newLine)
	}

	// Second run with same key deduplicates cleanly (still 2 lines).
	if _, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil); err != nil {
		t.Fatalf("second SetupSSH: %v", err)
	}
	lines2 := nonEmptyLines(string(env.shell.files[authPath]))
	if len(lines2) != 2 {
		t.Fatalf("authorized_keys duplicated on re-run: %q", lines2)
	}

	// Explicit ReplaceAllKeys=true replaces with only this device's key.
	if _, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath:   tree,
		ReplaceAllKeys: true,
	}, nil); err != nil {
		t.Fatalf("replace SetupSSH: %v", err)
	}
	lines3 := nonEmptyLines(string(env.shell.files[authPath]))
	if len(lines3) != 1 || lines3[0] != newLine {
		t.Fatalf("authorized_keys after ReplaceAllKeys = %q, want [%q]", lines3, newLine)
	}
}

// --- Audit #08: SetupSSH Captures Dropbear Host Key Fingerprint ---

func TestSetupSSHCapturesHostKeyFingerprintDistinctFromUserKey(t *testing.T) {
	t.Run("from_verified_transport", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		hostKP, err := sshclient.GenerateEd25519Keypair("router-host")
		if err != nil {
			t.Fatal(err)
		}
		env.shell.hostKeyFP = hostKP.Fingerprint
		res, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil)
		if err != nil {
			t.Fatalf("SetupSSH: %v", err)
		}
		if res.HostKeyFingerprint != hostKP.Fingerprint {
			t.Fatalf("HostKeyFingerprint = %q, want %q", res.HostKeyFingerprint, hostKP.Fingerprint)
		}
		if res.HostKeyFingerprint == res.Fingerprint {
			t.Fatal("HostKeyFingerprint must be distinct from user key Fingerprint")
		}
	})

	t.Run("from_dropbearkey_fallback", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		hostKP, err := sshclient.GenerateEd25519Keypair("router-host-db")
		if err != nil {
			t.Fatal(err)
		}
		env.shell.prefixes = append([]fakePrefix{{
			prefix: "for k in " + SSH32Dir + "/host_ed25519",
			result: fakeResult{
				stdout: "Public key portion is:\n" + hostKP.PublicKeyLine + "\nFingerprint: sha1!! ...\n",
				code:   0,
			},
		}}, env.shell.prefixes...)
		res, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil)
		if err != nil {
			t.Fatalf("SetupSSH: %v", err)
		}
		if res.HostKeyFingerprint != hostKP.Fingerprint {
			t.Fatalf("HostKeyFingerprint via dropbearkey = %q, want %q", res.HostKeyFingerprint, hostKP.Fingerprint)
		}
	})
}

// --- Audit #21: Save & Restore Original Silent-Upgrade Switches & Pre-Existing SSH Ownership ---

func TestInstallAndRestoreFullPersistsAndRestoresOriginalSwitches(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	daemon, core := installFixtures(t)
	// Non-uniform original values so we prove exact original values are restored.
	env.shell.switches = map[string]string{
		"CloudServer.AutoUpgrade":      "1",
		"CloudServer.ScheduledUpgrade": "0",
		"TimeUpgrade.TimerSwitch":      "1",
		"Upgrade.UpgradeUserCfgEn":     "1",
	}

	sshReady := false
	consoleUp := false
	env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, "ssh32/start.sh") {
					sshReady = true
				}
			},
		}, nil
	}
	env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
		if !sshReady {
			return nil, errors.New("ssh not bootstrapped yet")
		}
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					consoleUp = true
				}
			},
		}, nil
	}
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == ConsolePort && consoleUp
	}

	req := env.req()
	req.TelnetPassword = "telpw"
	instRes, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
		ZteplusXZPath:    daemon,
		CoreXZPath:       core,
		CoreName:         "meow-rs",
		SetupSSHIfNeeded: true,
		SSHOptions: SetupSSHOptions{
			DropbearPath: tree,
			LockUpgrade:  true,
		},
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus: %v", err)
	}
	if instRes.PreExistingSSH {
		t.Fatal("freshly bootstrapped SSH should have PreExistingSSH=false")
	}
	if instRes.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" ||
		instRes.OriginalSwitches["CloudServer.ScheduledUpgrade"] != "0" ||
		instRes.OriginalSwitches["TimeUpgrade.TimerSwitch"] != "1" ||
		instRes.OriginalSwitches["Upgrade.UpgradeUserCfgEn"] != "1" {
		t.Fatalf("unexpected OriginalSwitches: %+v", instRes.OriginalSwitches)
	}
	if !env.shell.has(RemoteRecordPath) {
		t.Fatalf("router install record %s was not written", RemoteRecordPath)
	}
	// All four switches must now be locked to 0.
	for k, v := range env.shell.switches {
		if v != "0" {
			t.Fatalf("switch %s = %q after install, want 0", k, v)
		}
	}

	// RestoreStock(RestoreFull) must read install-record.json before deleting
	// /Plugin/zteplus, restore original switch values, and remove companion-owned ssh32.
	restRes, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{
		Tier:        RestoreFull,
		ConfirmFull: true,
	}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock(full): %v", err)
	}
	if restRes.SSHKept || !restRes.TelnetClosed {
		t.Fatalf("unexpected restore result: %+v", restRes)
	}
	if len(restRes.RestoredSwitches) != 4 {
		t.Fatalf("RestoredSwitches = %v, want 4", restRes.RestoredSwitches)
	}
	if env.shell.switches["CloudServer.AutoUpgrade"] != "1" ||
		env.shell.switches["CloudServer.ScheduledUpgrade"] != "0" ||
		env.shell.switches["TimeUpgrade.TimerSwitch"] != "1" ||
		env.shell.switches["Upgrade.UpgradeUserCfgEn"] != "1" {
		t.Fatalf("switches were not restored to exact original values: %+v", env.shell.switches)
	}
}

func TestRestoreFullKeepsPreExistingSSHUnlessExplicitlyDeleted(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
	}
	recBytes, _ := json.Marshal(installRecord{
		SchemaVersion:  1,
		Product:        "zteplus",
		PreExistingSSH: true,
		OriginalSwitches: map[string]string{
			"CloudServer.AutoUpgrade": "1",
		},
	})
	env.shell.files[RemoteRecordPath] = recBytes

	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier:        RestoreFull,
		ConfirmFull: true,
	}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock(full): %v", err)
	}
	if !res.SSHKept {
		t.Fatal("RestoreFull removed pre-existing SSH without explicit DeletePreExistingSSH")
	}
	if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
		t.Fatal("pre-existing ssh32 PluginInfo row was removed")
	}
	if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
		t.Fatal("pre-existing ssh32 was deleted or stopped")
	}
	if len(res.Warnings) == 0 || !env.hasEvent("保留原有 SSH 固化") {
		t.Fatalf("expected warning about preserving pre-existing SSH: warnings=%v events=%v", res.Warnings, env.eventTitles())
	}

	// With DeletePreExistingSSH=true, removal is explicitly permitted.
	env.shell.files[RemoteRecordPath] = recBytes
	res2, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier:                 RestoreFull,
		ConfirmFull:          true,
		DeletePreExistingSSH: true,
	}, env.emit())
	if err != nil {
		t.Fatalf("RestoreStock(full, DeletePreExistingSSH): %v", err)
	}
	if res2.SSHKept {
		t.Fatal("DeletePreExistingSSH=true still kept ssh32")
	}
	if findPluginRow(env.shell.pluginRows, "ssh32") != nil {
		t.Fatal("ssh32 row survived DeletePreExistingSSH=true")
	}
}

// --- Regression Suite for Surgical Safety Fixes (#01, #02, #04, #05, #06, #07, #08, #18) ---

func TestAudit01StrictThreeStateConfigDetection(t *testing.T) {
	probePrefix := "if [ -s " + shellQuote(ConfigPath)

	t.Run("preserve_probe_failure_aborts_without_overwriting", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		origCfg := []byte(`{"auth":{"setup_complete":true,"ha_token":"keep-me"}}` + "\n")
		env.shell.files[ConfigPath] = append([]byte(nil), origCfg...)
		env.shell.prefixes = append([]fakePrefix{{
			prefix: probePrefix,
			result: fakeResult{stderr: "io error", code: 1},
		}}, env.shell.prefixes...)

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			ConfigMode:    "preserve",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "无法确认路由器现有配置状态，已中止安装以防误覆盖") {
			t.Fatalf("err = %v, want indeterminate config probe abort", err)
		}
		if !bytes.Equal(env.shell.files[ConfigPath], origCfg) {
			t.Fatalf("config.json was modified despite probe failure")
		}
		if len(env.shell.uploads) != 0 {
			t.Fatalf("uploads occurred despite probe failure: %v", env.shell.uploads)
		}
	})

	t.Run("auto_probe_garbage_output_aborts_without_overwriting", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		origCfg := []byte(`{"auth":{"setup_complete":true}}` + "\n")
		env.shell.files[ConfigPath] = append([]byte(nil), origCfg...)
		env.shell.prefixes = append([]fakePrefix{{
			prefix: probePrefix,
			result: fakeResult{stdout: "unexpected-banner\n", code: 0},
		}}, env.shell.prefixes...)

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			ConfigMode:    "auto",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "无法确认路由器现有配置状态，已中止安装以防误覆盖") {
			t.Fatalf("err = %v, want indeterminate config probe abort", err)
		}
		if !bytes.Equal(env.shell.files[ConfigPath], origCfg) {
			t.Fatal("config.json was overwritten despite indeterminate probe in auto mode")
		}
	})

	t.Run("preserve_absent_config_aborts", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			ConfigMode:    "preserve",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "未检测到现有 ZTEPlus 配置，无法按保留配置模式修复，请改用首次安装或重置模式") {
			t.Fatalf("err = %v, want absent preserve abort", err)
		}
		if len(env.shell.uploads) != 0 {
			t.Fatalf("uploads occurred despite absent preserve abort: %v", env.shell.uploads)
		}
	})

	t.Run("reset_mode_aborts_when_existing_config_backup_download_fails", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		origCfg := []byte(`{"auth":{"setup_complete":true,"ha_token":"must-backup"}}` + "\n")
		env.shell.files[ConfigPath] = append([]byte(nil), origCfg...)
		env.shell.failDownloads[ConfigPath] = true

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			ConfigMode:    "reset",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "备份") {
			t.Fatalf("err = %v, want reset backup failure abort", err)
		}
		if !bytes.Equal(env.shell.files[ConfigPath], origCfg) {
			t.Fatal("config.json was overwritten in reset mode despite backup download failure")
		}
	})
}

func TestAudit02RestoreFullConfigBinRejectionKeepsRescueAlive(t *testing.T) {
	env := newTestEnv(t)
	env.shell.pluginRows = []PluginInfoRow{
		{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
	}
	env.shell.telnetCfg["TS_Enable"] = "1"
	env.shell.telnetCfg["Lan_Enable"] = "1"
	env.web.uploadErr = errors.New("IF_ERRORID=3")

	binPath := filepath.Join(t.TempDir(), "stock.bin")
	if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    binPath,
	}, env.emit())
	if err == nil || !strings.Contains(err.Error(), "导入配置备份被拒绝（已保留 SSH 救援通道）") {
		t.Fatalf("err = %v, want rejected upload keeping SSH rescue channel", err)
	}
	if res == nil {
		t.Fatal("expected non-nil partial RestoreResult on UploadConfig rejection")
	}
	if !res.Partial || !res.SSHKept || res.TelnetClosed || res.Rebooted {
		t.Fatalf("res = %+v, want Partial=true SSHKept=true TelnetClosed=false Rebooted=false", res)
	}
	if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
		t.Fatal("ssh32 PluginInfo row was removed before UploadConfig succeeded")
	}
	if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
		t.Fatalf("SSH rescue channel was torn down despite UploadConfig rejection: %v", env.shell.seen)
	}
	if env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") || env.shell.wroteCommand("killall telnetd") {
		t.Fatalf("Telnet was closed despite UploadConfig rejection: %v", env.shell.seen)
	}
}

func TestAudit04IsolatedInstallBakPreservesSelfUpdatePrev(t *testing.T) {
	t.Run("repair_install_preserves_prev_and_cleans_install_bak", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		oldDaemon := []byte("\xfd7zXZ\x00previous-active-daemon")
		oldDaemonSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
		prevSelfUpdate := []byte("\xfd7zXZ\x00router-self-update-prev")
		prevSelfUpdateSHA := []byte(AssetDigest(prevSelfUpdate) + "  zteplus.xz\n")
		env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
		env.shell.files[DaemonSHA] = append([]byte(nil), oldDaemonSHA...)
		env.shell.files[DaemonXZ+".prev"] = append([]byte(nil), prevSelfUpdate...)
		env.shell.files[DaemonXZ+".prev.sha256"] = append([]byte(nil), prevSelfUpdateSHA...)
		env.shell.files[DaemonSHA+".prev"] = append([]byte(nil), prevSelfUpdateSHA...)
		env.shell.files[ConfigPath] = []byte(`{"auth":{"setup_complete":true}}` + "\n")

		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
					}
				},
			}, nil
		}

		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, env.emit())
		if err != nil {
			t.Fatalf("InstallZTEPlus repair: %v", err)
		}
		if !res.Installed {
			t.Fatal("expected Installed=true")
		}
		if !bytes.Equal(env.shell.files[DaemonXZ+".prev"], prevSelfUpdate) {
			t.Fatalf("self-update %s.prev was altered or deleted!", DaemonXZ)
		}
		if !bytes.Equal(env.shell.files[DaemonXZ+".prev.sha256"], prevSelfUpdateSHA) {
			t.Fatalf("self-update %s.prev.sha256 was altered or deleted!", DaemonXZ)
		}
		if !bytes.Equal(env.shell.files[DaemonSHA+".prev"], prevSelfUpdateSHA) {
			t.Fatalf("%s.prev was altered or deleted!", DaemonSHA)
		}
		for _, cmd := range env.shell.seen {
			if strings.Contains(cmd, DaemonXZ+".prev") || strings.Contains(cmd, DaemonSHA+".prev") {
				t.Fatalf("command touched self-update .prev path: %s", cmd)
			}
		}
		if !env.shell.wroteCommand(".install-bak-") {
			t.Fatal("expected isolated .install-bak-<txID> suffix during swap")
		}
		for p := range env.shell.files {
			if strings.Contains(p, ".install-bak-") {
				t.Fatalf("leftover .install-bak- file after successful install: %s", p)
			}
		}
	})

	t.Run("post_swap_failure_restores_from_install_bak_without_touching_prev", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		oldDaemon := []byte("\xfd7zXZ\x00previous-active-daemon")
		oldDaemonSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
		prevSelfUpdate := []byte("\xfd7zXZ\x00router-self-update-prev")
		prevSelfUpdateSHA := []byte(AssetDigest(prevSelfUpdate) + "  zteplus.xz\n")
		env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
		env.shell.files[DaemonSHA] = append([]byte(nil), oldDaemonSHA...)
		env.shell.files[DaemonXZ+".prev"] = append([]byte(nil), prevSelfUpdate...)
		env.shell.files[DaemonXZ+".prev.sha256"] = append([]byte(nil), prevSelfUpdateSHA...)
		// Fail a step AFTER DaemonXZ has been atomically swapped.
		env.shell.failUploads[AppDir+"/init.sh"] = true

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, env.emit())
		if err == nil {
			t.Fatal("expected install failure when init.sh upload failed")
		}
		if !bytes.Equal(env.shell.files[DaemonXZ], oldDaemon) {
			t.Fatalf("DaemonXZ was not restored from .install-bak- on failure: got %q", env.shell.files[DaemonXZ])
		}
		if !bytes.Equal(env.shell.files[DaemonSHA], oldDaemonSHA) {
			t.Fatalf("DaemonSHA was not restored from .install-bak- on failure: got %q", env.shell.files[DaemonSHA])
		}
		if !bytes.Equal(env.shell.files[DaemonXZ+".prev"], prevSelfUpdate) ||
			!bytes.Equal(env.shell.files[DaemonXZ+".prev.sha256"], prevSelfUpdateSHA) {
			t.Fatal("self-update .prev files were modified during rollback")
		}
		for p := range env.shell.files {
			if strings.Contains(p, ".install-bak-") {
				t.Fatalf("leftover .install-bak- file after rollback: %s", p)
			}
		}
	})
}

func TestAudit05HostKeyChangedNeverFallsBackToTelnet(t *testing.T) {
	t.Run("openWriteTransport_aborts_immediately", func(t *testing.T) {
		env := newTestEnv(t)
		telnetCalled := false
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, errors.Join(sshclient.ErrHostKeyChanged, errors.New("mismatch"))
		}
		env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
			telnetCalled = true
			return env.shell, nil
		}

		req := env.req()
		req.TelnetPassword = "working-telnet-pw"
		_, _, err := openWriteTransport(context.Background(), req, env.deps, nil, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("err = %v, want ErrHostKeyChanged", err)
		}
		if telnetCalled {
			t.Fatal("openWriteTransport fell back to Telnet despite ErrHostKeyChanged")
		}
		if len(env.web.uploaded) != 0 {
			t.Fatal("openWriteTransport attempted Web Telnet unlock despite ErrHostKeyChanged")
		}
	})

	t.Run("InstallZTEPlus_aborts_even_with_SetupSSHIfNeeded", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		telnetCalled := false
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, errors.Join(sshclient.ErrHostKeyChanged, errors.New("mismatch"))
		}
		env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
			telnetCalled = true
			return env.shell, nil
		}

		req := env.req()
		req.TelnetPassword = "working-telnet-pw"
		_, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
			ZteplusXZPath:    daemon,
			CoreXZPath:       core,
			SetupSSHIfNeeded: true,
		}, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("err = %v, want ErrHostKeyChanged", err)
		}
		if telnetCalled {
			t.Fatal("InstallZTEPlus fell back to Telnet despite ErrHostKeyChanged")
		}
	})
}

func TestAudit06AuthorizedKeysReadFailureFailsClosed(t *testing.T) {
	t.Run("download_error_aborts_without_overwriting", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		otherKP, err := sshclient.GenerateEd25519Keypair("other-device")
		if err != nil {
			t.Fatal(err)
		}
		otherLine, err := sshclient.AuthorizedKeysLine(otherKP.PublicKeyLine)
		if err != nil {
			t.Fatal(err)
		}
		authPath := SSH32Dir + "/dbd/authorized_keys"
		origContent := []byte(otherLine + "\n")
		env.shell.files[authPath] = append([]byte(nil), origContent...)
		env.shell.failDownloads[authPath] = true

		_, err = SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
			DropbearPath: tree,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "读取远端 authorized_keys 失败，已中止以防覆盖已有设备公钥") {
			t.Fatalf("err = %v, want fail-closed authorized_keys read error", err)
		}
		if env.shell.uploadedIndex(authPath) >= 0 {
			t.Fatal("authorized_keys was overwritten despite DownloadBytes error")
		}
		if !bytes.Equal(env.shell.files[authPath], origContent) {
			t.Fatal("existing authorized_keys bytes were modified")
		}
	})

	t.Run("existence_check_failure_aborts", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		authPath := SSH32Dir + "/dbd/authorized_keys"
		env.shell.commands["test -f "+shellQuote(authPath)+" && echo yes || echo no"] = fakeResult{stderr: "io err", code: 1}

		_, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
			DropbearPath: tree,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "authorized_keys") {
			t.Fatalf("err = %v, want fail-closed authorized_keys check error", err)
		}
		if env.shell.uploadedIndex(authPath) >= 0 {
			t.Fatal("authorized_keys was uploaded despite existence check error")
		}
	})
}

func TestAudit07LockUpgradeAfterPreflightRollbackAndLocalFallback(t *testing.T) {
	t.Run("failed_artifact_resolution_leaves_switches_untouched", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "1",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL: "https://example/missing-manifest.json",
			SSHOptions:  SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err == nil {
			t.Fatal("expected artifact resolution failure")
		}
		for k, v := range env.shell.switches {
			if v != "1" {
				t.Fatalf("switch %s was mutated to %q despite preflight artifact failure", k, v)
			}
		}
		if env.shell.wroteCommand("sendcmd 1 DB set CloudServer") {
			t.Fatal("lockUpgradeSwitches ran before artifact resolution preflight")
		}
	})

	t.Run("post_lock_upload_failure_writes_local_record_and_restores_switches", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "0",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		env.shell.failUploads[AppDir+"/init.sh"] = true

		// Capture local install-record.json at the exact moment switches are about to be mutated.
		var preLockLocalRec *installRecord
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if preLockLocalRec == nil && strings.Contains(cmd, "sendcmd 1 DB set CloudServer") {
						preLockLocalRec = readLocalInstallRecordFallback(env.workDir, env.req().HostOrDefault())
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err == nil {
			t.Fatal("expected upload failure")
		}
		// install-record.json must have been persisted inside the backup dir BEFORE mutating switches.
		if preLockLocalRec == nil {
			t.Fatal("local install-record.json was not written before mutating switches")
		}
		if !preLockLocalRec.PreExistingSSH || preLockLocalRec.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" ||
			preLockLocalRec.OriginalSwitches["CloudServer.ScheduledUpgrade"] != "0" {
			t.Fatalf("unexpected pre-lock local install-record.json: %+v", preLockLocalRec)
		}
		// Original switches must be restored cleanly after post-lock failure.
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" ||
			env.shell.switches["CloudServer.ScheduledUpgrade"] != "0" ||
			env.shell.switches["TimeUpgrade.TimerSwitch"] != "1" ||
			env.shell.switches["Upgrade.UpgradeUserCfgEn"] != "1" {
			t.Fatalf("switches were not restored after upload failure: %+v", env.shell.switches)
		}
		// After clean switch rollback, the uncommitted local install-record.json is cleaned up
		// so it never shadows an older committed install record.
		if afterRec := readLocalInstallRecordFallback(env.workDir, env.req().HostOrDefault()); afterRec != nil {
			t.Fatalf("uncommitted local install-record.json was not removed after clean rollback: %+v", afterRec)
		}
	})

	t.Run("restore_falls_back_to_local_install_record_when_remote_record_absent", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "0",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		env.shell.files[SSH32Dir+"/dropbear"] = []byte("existing-ssh")

		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
					}
				},
			}, nil
		}

		if _, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil); err != nil {
			t.Fatalf("InstallZTEPlus: %v", err)
		}
		// Simulate an earlier standard uninstall having removed /Plugin/zteplus/install-record.json
		// (and no /Plugin/ssh32/companion-meta.json because SSH was pre-existing).
		delete(env.shell.files, RemoteRecordPath)
		delete(env.shell.files, SSHMetaPath)

		restRes, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock(full): %v", err)
		}
		if !restRes.SSHKept {
			t.Fatal("RestoreFull did not preserve PreExistingSSH recovered from local install-record.json")
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" ||
			env.shell.switches["CloudServer.ScheduledUpgrade"] != "0" ||
			env.shell.switches["TimeUpgrade.TimerSwitch"] != "1" ||
			env.shell.switches["Upgrade.UpgradeUserCfgEn"] != "1" {
			t.Fatalf("RestoreFull did not restore OriginalSwitches from local fallback: %+v", env.shell.switches)
		}
	})
}

func TestAudit08AlwaysOpenPort9099AbortsAndHTTPReadiness(t *testing.T) {
	t.Run("always_open_9099_aborts_install", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches["CloudServer.AutoUpgrade"] = "1"
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort // refuses to close
		}

		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "旧版 ZTEPlus 控制台（:9099）未能停止，已中止安装") {
			t.Fatalf("res=%+v err=%v, want abort when :9099 stays open", res, err)
		}
		if len(env.shell.uploads) != 0 {
			t.Fatalf("binaries uploaded despite :9099 refusing to stop: %v", env.shell.uploads)
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" {
			t.Fatalf("switches were not restored when stop failed: %+v", env.shell.switches)
		}
	})

	t.Run("http_readiness_hook_failure_aborts_and_rolls_back", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		oldDaemon := []byte("\xfd7zXZ\x00previous-good")
		oldSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
		env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
		env.shell.files[DaemonSHA] = append([]byte(nil), oldSHA...)

		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
					}
				},
			}, nil
		}
		httpChecks := 0
		env.deps.ProbeConsoleHTTP = func(_ context.Context, _ string, port int, _ time.Duration) error {
			httpChecks++
			return errors.New("HTTP 502 bad gateway")
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "HTTP 就绪校验失败") {
			t.Fatalf("err = %v, want HTTP readiness failure", err)
		}
		if httpChecks == 0 {
			t.Fatal("ProbeConsoleHTTP was never called")
		}
		if !bytes.Equal(env.shell.files[DaemonXZ], oldDaemon) {
			t.Fatal("DaemonXZ was not rolled back after HTTP readiness failure")
		}
	})
}

func TestAudit18HonestNANDBadBlocksCheck(t *testing.T) {
	t.Run("readNANDBadBlocks_distinguishes_unreadable_sysfs", func(t *testing.T) {
		sh := newFakeShell()
		sh.prefixes = append([]fakePrefix{{
			prefix: "n=0; c=0;",
			result: fakeResult{stdout: "0 0\n", code: 0},
		}}, sh.prefixes...)
		bad, verified, err := readNANDBadBlocks(context.Background(), sh)
		if err != nil || bad != 0 || verified {
			t.Fatalf("readNANDBadBlocks('0 0') = (%d, %v, %v), want (0, false, nil)", bad, verified, err)
		}

		sh.prefixes[0].result = fakeResult{stdout: "0 8\n", code: 0}
		bad, verified, err = readNANDBadBlocks(context.Background(), sh)
		if err != nil || bad != 0 || !verified {
			t.Fatalf("readNANDBadBlocks('0 8') = (%d, %v, %v), want (0, true, nil)", bad, verified, err)
		}

		sh.prefixes[0].result = fakeResult{stdout: "2 8\n", code: 0}
		bad, verified, err = readNANDBadBlocks(context.Background(), sh)
		if err != nil || bad != 2 || !verified {
			t.Fatalf("readNANDBadBlocks('2 8') = (%d, %v, %v), want (2, true, nil)", bad, verified, err)
		}

		// Legacy single-integer mock output remains compatible.
		sh.prefixes[0].result = fakeResult{stdout: "0\n", code: 0}
		bad, verified, err = readNANDBadBlocks(context.Background(), sh)
		if err != nil || bad != 0 || !verified {
			t.Fatalf("readNANDBadBlocks('0') = (%d, %v, %v), want (0, true, nil)", bad, verified, err)
		}
	})

	t.Run("inspect_and_install_do_not_treat_unreadable_sysfs_as_zero", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.prefixes = append([]fakePrefix{{
			prefix: "n=0; c=0;",
			result: fakeResult{stdout: "0 0\n", code: 0},
		}}, env.shell.prefixes...)

		insp, err := Inspect(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if insp.BadBlocks != -1 {
			t.Fatalf("Inspect.BadBlocks = %d, want -1 when sysfs unreadable", insp.BadBlocks)
		}
		warned := false
		for _, w := range insp.Warnings {
			if strings.Contains(w, "NAND 坏块") {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("Inspect did not warn about unreadable NAND sysfs: %v", insp.Warnings)
		}

		daemon, core := installFixtures(t)
		if _, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
		}, nil); err == nil || !strings.Contains(err.Error(), "NAND 坏块") {
			t.Fatalf("InstallZTEPlus err = %v, want NAND bad-block rejection when sysfs unreadable", err)
		}
	})
}

func TestSR7410BackupInspectConfigBinAndCrossModelRestorePreflight(t *testing.T) {
	srProf, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("missing sr7410 profile")
	}
	srXML := []byte(`<DB>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PortControl" RowCount="1"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>
<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="1"/><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>
</DB>`)
	srBlob, err := ztecfg.Encode(srXML, srProf.Keys[0], srProf.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode(sr7410): %v", err)
	}

	t.Run("backup_auto_detects_sr7410_without_ssh", func(t *testing.T) {
		env := newTestEnv(t)
		env.configBin = srBlob
		env.web.configBlob = srBlob
		env.web.deviceInfo.Model = "" // Force key-based auto-detection from SR7410Key80748010
		env.web.deviceInfo.Firmware = "V1.0.0.7B4.8000"
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, errors.New("ssh closed")
		}
		req := env.req()
		req.ProfileID = "auto"

		bk, err := BackupStock(context.Background(), req, env.deps, nil)
		if err != nil {
			t.Fatalf("BackupStock(sr7410): %v", err)
		}
		if bk.ProfileID != "sr7410" {
			t.Fatalf("BackupResult.ProfileID = %q, want sr7410", bk.ProfileID)
		}
		if bk.Firmware != "V1.0.0.7B4.8000" {
			t.Fatalf("BackupResult.Firmware = %q, want V1.0.0.7B4.8000", bk.Firmware)
		}
		if !strings.Contains(bk.Model, "BE7200 Pro+") {
			t.Fatalf("BackupResult.Model = %q, want BE7200 Pro+", bk.Model)
		}
		raw, err := os.ReadFile(filepath.Join(bk.Dir, "manifest.json"))
		if err != nil {
			t.Fatalf("read manifest.json: %v", err)
		}
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal manifest: %v", err)
		}
		if m.ProfileID != "sr7410" || m.Firmware != "V1.0.0.7B4.8000" {
			t.Fatalf("manifest = %+v, want sr7410 + V1.0.0.7B4.8000", m)
		}

		// PopulateInspectFromConfigBin with "auto" upgrades InspectResult to sr7410
		// and reconciles SR7410's 7B4 firmware baseline warning.
		res := &InspectResult{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
			Model:     ztecfg.DefaultProfiles()[0].DisplayName,
			Firmware:  "V1.0.0.6B1.8000",
		}
		if !PopulateInspectFromConfigBin(res, bk.ConfigPath, "auto") {
			t.Fatal("PopulateInspectFromConfigBin returned false")
		}
		if res.ProfileID != "sr7410" || !strings.Contains(res.Model, "BE7200 Pro+") {
			t.Fatalf("upgraded inspect = (%q, %q), want sr7410 / BE7200 Pro+", res.ProfileID, res.Model)
		}
		foundWarn := false
		for _, w := range res.Warnings {
			if strings.Contains(w, "V1.0.0.7B4.8000") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected reconciled SR7410 firmware baseline warning, got %v", res.Warnings)
		}
	})

	t.Run("restore_preflight_rejects_be5100_backup_on_sr7410_before_teardown", func(t *testing.T) {
		env := newTestEnv(t)
		// Router is SR7410; backup file is BE5100 (stock-fixture).
		env.web.deviceInfo.Model = "ZXSLC SR7410"
		env.web.deviceInfo.Firmware = "V1.0.0.7B4.8000"
		beCfgPath := filepath.Join(t.TempDir(), "be5100-config.bin")
		if err := os.WriteFile(beCfgPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}
		req := env.req()
		req.ProfileID = "auto"

		_, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    beCfgPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "机型档案") {
			t.Fatalf("expected cross-model preflight rejection, got: %v", err)
		}
		if len(env.shell.seen) != 0 {
			t.Fatalf("restore mutated router over SSH despite cross-model preflight failure: %v", env.shell.seen)
		}
	})

	t.Run("backup_rejects_pinned_be5100_on_sr7410_device", func(t *testing.T) {
		env := newTestEnv(t)
		sr7410, ok := ztecfg.ProfileByID("sr7410")
		if !ok {
			t.Fatal("sr7410 profile missing")
		}
		srBlob, err := ztecfg.Encode(
			[]byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`),
			sr7410.Keys[0], sr7410.ChunkSize,
		)
		if err != nil {
			t.Fatal(err)
		}
		env.web.configBlob = srBlob
		env.web.deviceInfo.Model = ""
		env.web.deviceInfo.Firmware = "V1.0.0.7B4.8000"
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, errors.New("ssh closed")
		}
		req := env.req()
		req.ProfileID = "be5100"
		if _, err := BackupStock(context.Background(), req, env.deps, nil); err == nil || !strings.Contains(err.Error(), "已固定机型档案") {
			t.Fatalf("expected pinned profile mismatch error on BackupStock, got %v", err)
		}
	})
}
