package localui

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"zteplus-companion/core/workflow"
)

func TestBackupFileIntegrityDoesNotImplyKnownFirmware(t *testing.T) {
	wd := t.TempDir()
	const host = "192.0.2.1"
	m := workflow.Manifest{ProfileID: "be5100", Host: host}
	d := seedBackupDir(t, wd, "01", []byte("synthetic"), m, true)
	if err := os.WriteFile(filepath.Join(d, "device.json"), []byte(`{"firmware":"demo"}`), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := ListBackups(wd)
	if err != nil || len(list) != 1 || !list[0].Verified || list[0].FirmwareRecorded || list[0].Firmware != "demo" {
		t.Fatal("missing firmware must remain a hint", err)
	}
	if got, previous := verifiedBackup(wd, host, "be5100", "demo"); got != nil || previous {
		t.Fatal("unknown firmware counted as current or previous")
	}
	m.Firmware = "demo"
	seedBackupDir(t, wd, "02", []byte("another"), m, true)
	if got, _ := verifiedBackup(wd, host, "be5100", "demo"); got == nil || !got.FirmwareRecorded {
		t.Fatal("recorded firmware missing")
	}
	if got, previous := verifiedBackup(wd, host, "be5100", "new"); got != nil || !previous {
		t.Fatal("firmware change not detected")
	}
}

func TestVaultRequiresListedConfig(t *testing.T) {
	dir := t.TempDir()
	d := seedBackupDir(t, dir, "01", []byte("unlisted"), workflow.Manifest{}, false)
	name := filepath.Join(d, "device.json")
	if err := os.WriteFile(name, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, n, err := workflow.FileDigest(name)
	if err != nil {
		t.Fatal(err)
	}
	clean := true
	m := workflow.Manifest{ProfileID: "be5100", Firmware: "demo", CleanStock: &clean, Files: []workflow.ManifestEntry{{Path: "device.json", SHA256: hash, Size: n}}}
	if err = workflow.WriteManifest(d, m); err != nil {
		t.Fatal(err)
	}
	items, err := ListBackups(dir)
	if err != nil || len(items) != 1 || items[0].Verified || items[0].FirmwareRecorded || items[0].CleanStock != nil {
		t.Fatal("manifest verified an unrelated file", err)
	}
	if b, _ := verifiedBackup(dir, "", "be5100", "demo"); b != nil {
		t.Fatal("unlisted data became a recovery baseline")
	}
}

func TestRestoreShowsFirmwareWarningBeforeSending(t *testing.T) {
	node, e := exec.LookPath("node")
	if e != nil {
		t.Skip("node unavailable")
	}
	script := `
 const assert=require("node:assert/strict"),vm=require("node:vm");
 const src=require("node:fs").readFileSync("ui/app.js","utf8");
 const code=src.slice(src.indexOf("  function confirmThen("),src.indexOf("  function planAndConfirmRestore("));
 let sent=0,prompt="";
 const mock={state:{backups:[]},appendLog(){},confirmDialog(t,text){prompt=text;return Promise.resolve(false)},post(){sent++;throw Error("unexpected write")}};
 vm.runInNewContext(code,mock);
 const it={verified:true,same_device:true,firmware:"demo",firmware_recorded:true,profile_id:"one",host:"one",config_bin_path:"fixture"};
 const live={web_ok:true,profile_id:"one",host:"one",firmware:"DEMO"};
 const note=mock.backupFirmwareNote;
 assert.equal(note(it,live),"");
 assert.match(note(it,{}),/重新检测/);
 assert.match(note(it,{...live,profile_id:"two"}),/机型/);
 assert.equal(note(it,{...live,host:"two"}),"");
 assert.match(note({...it,same_device:false},live),/同一台/);
 assert.match(note(it,{...live,firmware:"other"}),/固件不同/);
 assert.match(note({...it,verified:false},live),/清单/);
 mock.state.lastInspect=live;
 mock.state.backups=[{...it,firmware_recorded:false}];
 (async()=>{
 await mock.confirmThen("restore","summary",{restore_config:true,config_bin_path:"fixture"},true,{});
 assert.match(prompt,/未记录固件/);
 await mock.confirmThen("restore","summary",{restore_config:true,config_bin_path:"outside"},true,{});
 assert.match(prompt,/清单/);
 await mock.confirmThen("restore","summary",{restore_config:false},true,{});
 assert.equal(prompt,"summary");
 assert.equal(sent,0);
 })().catch(e=>{console.error(e);process.exitCode=1});
 `
	if out, e := exec.Command(node, "-e", script).CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, out)
	}
}
