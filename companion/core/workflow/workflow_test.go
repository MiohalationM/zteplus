package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

// fakeShell is an offline Transport that emulates the router's BusyBox shell,
// sendcmd database, and file system.
type fakeShell struct {
	mu sync.Mutex

	// files is the remote filesystem.
	files map[string][]byte
	// modes records the permission each upload asked for.
	modes map[string]uint32
	// commands maps an exact command to a canned result.
	commands map[string]fakeResult
	// prefixes maps a command prefix to a canned result (first match wins).
	prefixes []fakePrefix
	// defaultCode is returned for unhandled commands.
	defaultCode int
	// freeBytes is what `df -k /Plugin` reports (in bytes).
	freeBytes int64
	// badBlocks is what the MTD scan reports.
	badBlocks int
	// pluginRows is the mutable PluginInfo table.
	pluginRows []PluginInfoRow
	// switches is the mutable upgrade-switch table.
	switches map[string]string
	// telnetCfg is the mutable TelnetCfg table.
	telnetCfg map[string]string
	// seen records every command.
	seen []string
	// uploads records every uploaded path in order.
	uploads []string
	// failUploads makes UploadBytes fail for matching paths.
	failUploads map[string]bool
	// failDownloads makes DownloadBytes fail for matching paths.
	failDownloads map[string]bool
	// closed records Close.
	closed bool
	// user is returned by User().
	user string
	// hostKeyFP is returned by HostKeyFingerprint().
	hostKeyFP string
	// onRun optionally observes every executed command (e.g. to simulate daemon stop).
	onRun func(command string)
}

type fakeResult struct {
	stdout string
	stderr string
	code   int
}

type fakePrefix struct {
	prefix string
	result fakeResult
}

func newFakeShell() *fakeShell {
	return &fakeShell{
		files:         map[string][]byte{},
		modes:         map[string]uint32{},
		commands:      map[string]fakeResult{},
		freeBytes:     20 * MiB,
		badBlocks:     0,
		switches:      map[string]string{"CloudServer.AutoUpgrade": "1", "CloudServer.ScheduledUpgrade": "1", "TimeUpgrade.TimerSwitch": "1", "Upgrade.UpgradeUserCfgEn": "1"},
		telnetCfg:     map[string]string{"TS_Enable": "0", "Lan_Enable": "0", "Wan_Enable": "0", "TS_Port": "23", "TS_UName": "root", "TS_UPwd": ""},
		failUploads:   map[string]bool{},
		failDownloads: map[string]bool{},
		user:          "root",
	}
}

func (f *fakeShell) User() string               { return f.user }
func (f *fakeShell) HostKeyFingerprint() string { return f.hostKeyFP }

func (f *fakeShell) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func fakeSwitchTable(cmd string, switches map[string]string) string {
	table := strings.Fields(cmd)[4]
	var b strings.Builder
	fmt.Fprintf(&b, `<Tbl name="%s" RowCount="1"><Row No="0">`, table)
	for key, value := range switches {
		if field, ok := strings.CutPrefix(key, table+"."); ok {
			fmt.Fprintf(&b, `<DM name="%s" val="%s"/>`, field, value)
		}
	}
	return b.String() + "</Row></Tbl>"
}

func isSwitchRead(cmd string) bool {
	for _, table := range []string{"CloudServer", "TimeUpgrade", "Upgrade"} {
		if cmd == "sendcmd 1 DB p "+table+" 2>/dev/null" {
			return true
		}
	}
	return false
}

func (f *fakeShell) Run(ctx context.Context, command string) (string, string, int, error) {
	f.mu.Lock()
	f.seen = append(f.seen, command)
	cb := f.onRun
	f.mu.Unlock()
	if cb != nil {
		cb(command)
	}

	if err := ctx.Err(); err != nil {
		return "", "", 1, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if command == postRebootFlashReadyCmd {
		return "/Plugin rw\nREADY\n", "", 0, nil
	}
	if res, ok := f.commands[command]; ok {
		return res.stdout, res.stderr, res.code, nil
	}
	for _, p := range f.prefixes {
		if strings.HasPrefix(command, p.prefix) {
			return p.result.stdout, p.result.stderr, p.result.code, nil
		}
	}

	switch {
	case strings.HasPrefix(command, "df -k "):
		return fmt.Sprintf("Filesystem           1K-blocks      Used Available Use%% Mounted on\n/dev/mtdblock7           30720     20000     %d  65%% /Plugin\n",
			f.freeBytes/1024), "", 0, nil

	case strings.Contains(command, "/sys/class/mtd/mtd*/bad_blocks"):
		return fmt.Sprintf("%d\n", f.badBlocks), "", 0, nil

	case isSwitchRead(command):
		return fakeSwitchTable(command, f.switches), "", 0, nil
	case strings.Contains(command, "sendcmd 1 DB set") &&
		(strings.Contains(command, "CloudServer") || strings.Contains(command, "TimeUpgrade") ||
			strings.Contains(command, "Upgrade ")):
		fields := strings.Fields(command)
		// sendcmd 1 DB set <table> <row> <field> <value>
		if len(fields) >= 8 {
			table, field, value := fields[4], fields[6], fields[7]
			f.switches[table+"."+field] = value
		}
		return "", "", 0, nil

	case strings.Contains(command, "sendcmd 1 DB set") && strings.Contains(command, "TelnetCfg"):
		fields := strings.Fields(command)
		if len(fields) >= 8 {
			field, value := fields[6], fields[7]
			f.telnetCfg[field] = value
		}
		return "", "", 0, nil

	case strings.Contains(command, "sendcmd 1 DB set") && strings.Contains(command, "PortControl"):
		return "", "", 0, nil

	case strings.Contains(command, "sendcmd 1 DB p TelnetCfg"):
		var b strings.Builder
		b.WriteString("<Tbl name=\"TelnetCfg\" RowCount=\"1\">\n<Row No=\"0\">\n")
		keys := make([]string, 0, len(f.telnetCfg))
		for k := range f.telnetCfg {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "<DM name=%q val=%q/>\n", k, f.telnetCfg[k])
		}
		b.WriteString("</Row>\n</Tbl>\n")
		return b.String(), "", 0, nil

	case command == "sendcmd 1 DB p PluginInfo 2>/dev/null":
		return renderPluginInfo(f.pluginRows), "", 0, nil

	case command == "sendcmd 1 DB addr PluginInfo":
		// Append one empty row, like the device does.
		row := nextPluginRow(f.pluginRows)
		f.pluginRows = append(f.pluginRows, PluginInfoRow{Row: row, Fields: map[string]string{}})
		return "", "", 0, nil

	case strings.HasPrefix(command, "sendcmd 1 DB set PluginInfo"):
		fields := strings.Fields(command)
		// sendcmd 1 DB set PluginInfo <row> <field> <value...>
		if len(fields) >= 8 {
			rowNo := fields[5]
			field := fields[6]
			value := strings.Join(fields[7:], " ")
			value = strings.Trim(value, `"`)
			for i := range f.pluginRows {
				if fmt.Sprint(f.pluginRows[i].Row) == rowNo {
					if f.pluginRows[i].Fields == nil {
						f.pluginRows[i].Fields = map[string]string{}
					}
					f.pluginRows[i].Fields[field] = value
					switch field {
					case "ID":
						f.pluginRows[i].ID = value
					case "Name":
						f.pluginRows[i].Name = value
					case "StartCMD":
						f.pluginRows[i].StartCMD = value
					}
				}
			}
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "sendcmd 1 DB delr PluginInfo"):
		fields := strings.Fields(command)
		if len(fields) >= 6 {
			rowNo := fields[5]
			out := f.pluginRows[:0]
			for _, row := range f.pluginRows {
				if fmt.Sprint(row.Row) != rowNo {
					out = append(out, row)
				}
			}
			f.pluginRows = out
		}
		return "", "", 0, nil

	case command == "sendcmd 1 DB save && sync":
		return "", "", 0, nil

	case strings.HasPrefix(command, "cat /proc/zte/verinfo/softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil

	case strings.HasPrefix(command, "cat /proc/capability/boardtype"):
		return "SR7100\n", "", 0, nil

	case strings.HasPrefix(command, "if [ -s ") && strings.Contains(command, "echo exists; elif [ -e "):
		if start := strings.IndexByte(command, '\''); start >= 0 {
			if end := strings.IndexByte(command[start+1:], '\''); end > 0 {
				target := command[start+1 : start+1+end]
				if data, ok := f.files[target]; ok {
					if len(data) > 0 {
						return "exists\n", "", 0, nil
					}
					return "empty\n", "", 0, nil
				}
				return "absent\n", "", 0, nil
			}
		}
		return "", "", 1, nil

	case strings.HasPrefix(command, "test -f "), strings.HasPrefix(command, "test -s "):
		fields := strings.Fields(command)
		if len(fields) >= 3 {
			flag := fields[1]
			target := strings.Trim(fields[2], "'\"")
			if data, ok := f.files[target]; ok && (flag == "-f" || len(data) > 0) {
				return "yes\n", "", 0, nil
			}
		}
		return "no\n", "", 0, nil

	case strings.HasPrefix(command, "test -d "), strings.HasPrefix(command, "test -e "):
		fields := strings.Fields(command)
		if len(fields) >= 3 {
			target := strings.Trim(fields[2], "'\"")
			if _, ok := f.files[target]; ok {
				return "yes\n", "", 0, nil
			}
			if f.hasPrefix(target + "/") {
				return "yes\n", "", 0, nil
			}
		}
		return "no\n", "", 0, nil

	case strings.HasPrefix(command, "p=") && strings.Contains(command, `if mv -f "$pn" "$p" && mv -f "$sn" "$s";`):
		// Atomic staged binary swap command from uploadStagedBinary.
		vars := parseShellAssignments(command)
		p, s, pn, sn, bx, bs := vars["p"], vars["s"], vars["pn"], vars["sn"], vars["bx"], vars["bs"]
		_, existed := f.files[p]
		_, sExisted := f.files[s]
		if bx != "" {
			delete(f.files, bx)
			if pData, ok := f.files[p]; ok {
				f.files[bx] = append([]byte(nil), pData...)
			}
		}
		if bs != "" {
			delete(f.files, bs)
			if sData, ok := f.files[s]; ok {
				f.files[bs] = append([]byte(nil), sData...)
			}
		}
		if pnData, ok := f.files[pn]; ok {
			f.files[p] = pnData
			delete(f.files, pn)
		}
		if snData, ok := f.files[sn]; ok {
			f.files[s] = snData
			delete(f.files, sn)
		}
		eBit, seBit := 0, 0
		if existed {
			eBit = 1
		}
		if sExisted {
			seBit = 1
		}
		return fmt.Sprintf("%d %d\n", eBit, seBit), "", 0, nil

	case strings.HasPrefix(command, "p=") && strings.Contains(command, "b=") && strings.Contains(command, "echo existed; else echo new"):
		// Transactional file backup prep from uploadTransactionalFile.
		vars := parseShellAssignments(command)
		p, b := vars["p"], vars["b"]
		delete(f.files, b)
		if pData, ok := f.files[p]; ok {
			f.files[b] = append([]byte(nil), pData...)
			return "existed\n", "", 0, nil
		}
		return "new\n", "", 0, nil

	case strings.HasPrefix(command, "p=") && strings.Contains(command, `if [ -f "$b" ]; then mv -f "$b" "$p"`):
		// Rollback command from rollbackUploadedFiles.
		vars := parseShellAssignments(command)
		p, b := vars["p"], vars["b"]
		if bData, ok := f.files[b]; ok {
			f.files[p] = bData
			delete(f.files, b)
		} else if strings.Contains(command, `else rm -f "$p"`) {
			delete(f.files, p)
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "p=") && strings.Contains(command, `if [ -f "$bx" ]; then mv -f "$bx" "$p"`):
		// Rollback command from rollbackSwappedBinaries.
		vars := parseShellAssignments(command)
		p, s, bx, bs := vars["p"], vars["s"], vars["bx"], vars["bs"]
		if bxData, ok := f.files[bx]; ok {
			f.files[p] = bxData
			delete(f.files, bx)
		} else if strings.Contains(command, `else rm -f "$p"`) {
			delete(f.files, p)
		}
		if bsData, ok := f.files[bs]; ok {
			f.files[s] = bsData
			delete(f.files, bs)
		} else if strings.Contains(command, `else rm -f "$s"`) {
			delete(f.files, s)
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "rm -f "):
		rest := strings.TrimPrefix(command, "rm -f ")
		if idx := strings.Index(rest, " && "); idx >= 0 {
			rest = rest[:idx]
		}
		for _, arg := range shellArgs(rest) {
			delete(f.files, arg)
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "rm -rf "):
		rest := strings.TrimPrefix(command, "rm -rf ")
		after := ""
		if idx := strings.Index(rest, " && "); idx >= 0 {
			after = strings.TrimSpace(rest[idx+4:])
			rest = rest[:idx]
		}
		for _, arg := range shellArgs(rest) {
			delete(f.files, arg)
			prefix := strings.TrimRight(arg, "/") + "/"
			for k := range f.files {
				if strings.HasPrefix(k, prefix) {
					delete(f.files, k)
				}
			}
		}
		if strings.HasPrefix(after, "cp -a ") {
			args := shellArgs(strings.TrimPrefix(after, "cp -a "))
			if len(args) == 2 {
				src, dst := strings.TrimRight(args[0], "/"), strings.TrimRight(args[1], "/")
				srcPrefix := src + "/"
				copied := map[string][]byte{}
				for k, v := range f.files {
					if k == src {
						copied[dst] = append([]byte(nil), v...)
					} else if strings.HasPrefix(k, srcPrefix) {
						copied[dst+"/"+strings.TrimPrefix(k, srcPrefix)] = append([]byte(nil), v...)
					}
				}
				for k, v := range copied {
					f.files[k] = v
				}
			}
		} else if strings.HasPrefix(after, "mv ") {
			args := shellArgs(strings.TrimPrefix(after, "mv "))
			if len(args) == 2 {
				src, dst := strings.TrimRight(args[0], "/"), strings.TrimRight(args[1], "/")
				srcPrefix := src + "/"
				moved := map[string][]byte{}
				for k, v := range f.files {
					if k == src {
						moved[dst] = append([]byte(nil), v...)
						delete(f.files, k)
					} else if strings.HasPrefix(k, srcPrefix) {
						moved[dst+"/"+strings.TrimPrefix(k, srcPrefix)] = append([]byte(nil), v...)
						delete(f.files, k)
					}
				}
				for k, v := range moved {
					f.files[k] = v
				}
			}
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "chmod ") && strings.Contains(command, " && mv -f "):
		idx := strings.Index(command, " && mv -f ")
		mvPart := command[idx+len(" && mv -f "):]
		if andIdx := strings.Index(mvPart, " && "); andIdx >= 0 {
			mvPart = mvPart[:andIdx]
		}
		args := shellArgs(mvPart)
		if len(args) == 2 {
			if data, ok := f.files[args[0]]; ok {
				f.files[args[1]] = data
				delete(f.files, args[0])
			}
		}
		return "", "", 0, nil

	case strings.HasPrefix(command, "mkdir -p "), strings.HasPrefix(command, "chmod "),
		strings.HasPrefix(command, ": > "),
		strings.HasPrefix(command, "umount "),
		strings.HasPrefix(command, "sendcmd"), strings.Contains(command, "pkill"):
		return "", "", 0, nil

	case strings.HasPrefix(command, "mv "):
		mvPart := strings.TrimPrefix(command, "mv ")
		if andIdx := strings.Index(mvPart, " && "); andIdx >= 0 {
			mvPart = mvPart[:andIdx]
		}
		args := shellArgs(mvPart)
		if len(args) == 3 && args[0] == "-f" {
			args = args[1:]
		}
		if len(args) == 2 {
			if data, ok := f.files[args[0]]; ok {
				f.files[args[1]] = data
				delete(f.files, args[0])
			}
		}
		return "", "", 0, nil

	case strings.Contains(command, "sha256sum"):
		// Prefer longest exact path match so .xz.new never collides with .xz.
		bestPath := ""
		var bestData []byte
		for p, data := range f.files {
			if strings.Contains(command, "'"+p+"'") || strings.Contains(command, " "+p+" ") || strings.HasSuffix(command, " "+p) {
				if len(p) > len(bestPath) {
					bestPath = p
					bestData = data
				}
			}
		}
		if bestPath == "" {
			for p, data := range f.files {
				if strings.Contains(command, p) && len(p) > len(bestPath) {
					bestPath = p
					bestData = data
				}
			}
		}
		if bestPath != "" {
			sum := sha256.Sum256(bestData)
			return hex.EncodeToString(sum[:]) + "  " + bestPath + "\n", "", 0, nil
		}
		return "", "", 1, nil

	case strings.HasPrefix(command, "cat "):
		target := strings.Trim(strings.TrimSpace(strings.TrimPrefix(command, "cat ")), "'")
		target = strings.TrimSuffix(target, " 2>/dev/null")
		target = strings.Trim(strings.TrimSpace(target), "'")
		if data, ok := f.files[target]; ok {
			return string(data), "", 0, nil
		}
		return "", "", 1, nil

	case strings.HasPrefix(command, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil

	case strings.Contains(command, "ps 2>/dev/null"):
		return "  123 root  zteplus\n  456 root  dropbear\n", "", 0, nil
	}
	return "", "", f.defaultCode, nil
}

func (f *fakeShell) hasPrefix(prefix string) bool {
	for p := range f.files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeShell) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failUploads[remotePath] {
		return fmt.Errorf("fake: upload of %s rejected", remotePath)
	}
	f.files[remotePath] = append([]byte(nil), data...)
	f.modes[remotePath] = perm
	f.uploads = append(f.uploads, remotePath)
	return nil
}

func (f *fakeShell) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDownloads[remotePath] {
		return nil, fmt.Errorf("fake: download of %s failed", remotePath)
	}
	data, ok := f.files[remotePath]
	if !ok {
		return nil, fmt.Errorf("fake: %s does not exist", remotePath)
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeShell) has(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.files[path]; ok {
		return true
	}
	return f.hasPrefix(path + "/")
}

func (f *fakeShell) wroteCommand(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.seen {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func (f *fakeShell) commandIndex(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.seen {
		if strings.Contains(c, substr) {
			return i
		}
	}
	return -1
}

func (f *fakeShell) uploadedIndex(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, p := range f.uploads {
		if p == path {
			return i
		}
	}
	return -1
}

func parseShellAssignments(command string) map[string]string {
	vars := map[string]string{}
	for _, part := range strings.Split(command, ";") {
		part = strings.TrimSpace(part)
		if eq := strings.IndexByte(part, '='); eq > 0 && eq <= 2 {
			k := part[:eq]
			v := strings.Trim(part[eq+1:], "'\"")
			vars[k] = v
		}
	}
	return vars
}

func shellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ' ' && !inQuote:
			if cur.Len() > 0 {
				out = append(out, strings.Trim(cur.String(), "'"))
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, strings.Trim(cur.String(), "'"))
	}
	return out
}

func renderPluginInfo(rows []PluginInfoRow) string {
	var b strings.Builder
	b.WriteString("<Tbl name=\"PluginInfo\" RowCount=\"")
	fmt.Fprintf(&b, "%d\">\n", len(rows))
	for _, row := range rows {
		fmt.Fprintf(&b, "<Row No=\"%d\">\n", row.Row)
		keys := make([]string, 0, len(row.Fields))
		for k := range row.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "<DM name=%q val=%q/>\n", k, row.Fields[k])
		}
		b.WriteString("</Row>\n")
	}
	b.WriteString("</Tbl>\n")
	return b.String()
}

// fakeWeb emulates the stock admin web client.
type fakeWeb struct {
	mu sync.Mutex

	password string
	// configBlob is returned by DownloadConfig.
	configBlob []byte
	// uploaded records UploadConfig payloads.
	uploaded [][]byte
	// loginErr / downloadErr / uploadErr inject failures.
	loginErr    error
	downloadErr error
	uploadErr   error
	// deviceInfo is returned by DeviceInfo.
	deviceInfo WebDeviceInfo
	// loggedIn tracks Login.
	loggedIn bool
	// rebootErr injects a reboot failure.
	rebootErr error
	// rebootWaited records WaitForReboot calls.
	rebootWaited int
	// closed records CloseIdleConnections.
	closed bool
}

func (w *fakeWeb) Login(ctx context.Context, password string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.loginErr != nil {
		return w.loginErr
	}
	if password != w.password {
		return fmt.Errorf("fake web: wrong password")
	}
	w.loggedIn = true
	return nil
}

func (w *fakeWeb) DeviceInfo(ctx context.Context) (WebDeviceInfo, error) {
	if !w.loggedIn {
		return WebDeviceInfo{}, errors.New("fake web: not authenticated")
	}
	return w.deviceInfo, nil
}

func (w *fakeWeb) DownloadConfig(ctx context.Context) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.downloadErr != nil {
		return nil, w.downloadErr
	}
	if !w.loggedIn {
		return nil, errors.New("fake web: not authenticated")
	}
	return append([]byte(nil), w.configBlob...), nil
}

func (w *fakeWeb) UploadConfig(ctx context.Context, blob []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uploadErr != nil {
		return w.uploadErr
	}
	if !w.loggedIn {
		return errors.New("fake web: not authenticated")
	}
	w.uploaded = append(w.uploaded, append([]byte(nil), blob...))
	return nil
}

func (w *fakeWeb) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	w.mu.Lock()
	w.rebootWaited++
	err := w.rebootErr
	w.mu.Unlock()
	if progress != nil {
		progress("fake reboot")
	}
	return err
}

func (w *fakeWeb) CloseIdleConnections() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
}

// newStockConfig builds a real Type-4 container for the fake device.
func newStockConfig(t *testing.T) []byte {
	t.Helper()
	xml := []byte(`<DB>
<Tbl name="PortControl" RowCount="2">
<Row No="0">
<DM name="ServName" val="HTTP"/>
<DM name="ServIPMode" val="3"/>
</Row>
<Row No="1">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Wan_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val=""/>
</Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xml, ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode stock config: %v", err)
	}
	return blob
}

// testEnv bundles the fakes for one test.
type testEnv struct {
	shell     *fakeShell
	web       *fakeWeb
	deps      Deps
	events    []Event
	workDir   string
	sshKey    string
	telnetOK  bool
	sshOpen   bool
	configBin []byte
	// openPorts is what the fake TCP probe reports.
	openPorts map[int]bool
	// probeCalls records every probe so a test can assert nothing dialled out.
	probeCalls []string
	// mu guards openPorts / probeCalls: Inspect probes concurrently.
	mu sync.Mutex
}

// setOpenPorts replaces the fake port map under the mutex.
func (env *testEnv) setOpenPorts(ports map[int]bool) {
	env.mu.Lock()
	defer env.mu.Unlock()
	env.openPorts = ports
}

// probes returns a copy of the recorded probe targets.
func (env *testEnv) probes() []string {
	env.mu.Lock()
	defer env.mu.Unlock()
	return append([]string(nil), env.probeCalls...)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{
		shell:     newFakeShell(),
		web:       &fakeWeb{password: "admin-pw"},
		workDir:   t.TempDir(),
		sshOpen:   true,
		configBin: newStockConfig(t),
	}
	env.openPorts = map[int]bool{}
	env.shell.onRun = func(command string) {
		env.mu.Lock()
		defer env.mu.Unlock()
		if strings.Contains(command, "killall dropbear") {
			env.openPorts[SSHPort] = false
		}
		if strings.Contains(command, "killall telnetd") {
			env.openPorts[TelnetPort] = false
		}
	}
	env.web.configBlob = env.configBin
	env.web.deviceInfo = WebDeviceInfo{
		Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000", Hardware: "V1.0", Serial: "SN-TEST",
	}
	env.deps = Deps{
		NewWeb: func(req Request) WebAPI { return env.web },
		OpenSSH: func(ctx context.Context, req Request) (Transport, error) {
			if !env.sshOpen {
				return nil, errors.New("fake: ssh refused")
			}
			return env.shell, nil
		},
		OpenTelnet: func(ctx context.Context, req Request) (Transport, error) {
			if !env.telnetOK {
				return nil, errors.New("fake: telnet refused")
			}
			return env.shell, nil
		},
		Now:   func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
		Probe: func(ctx context.Context, host string, port int, timeout time.Duration) bool {
			env.mu.Lock()
			defer env.mu.Unlock()
			env.probeCalls = append(env.probeCalls, fmt.Sprintf("%s:%d", host, port))
			return env.openPorts[port]
		},
		DownloadArtifact: func(ctx context.Context, url, wantSHA string) ([]byte, error) {
			return nil, fmt.Errorf("fake: no download for %s", url)
		},
	}
	return env
}

func (env *testEnv) req() Request {
	return Request{
		Host:        "192.168.5.1",
		WebPassword: "admin-pw",
		WorkDir:     env.workDir,
	}
}

func (env *testEnv) emit() ProgressFunc {
	return func(e Event) { env.events = append(env.events, e) }
}

func (env *testEnv) eventTitles() []string {
	out := make([]string, 0, len(env.events))
	for _, e := range env.events {
		out = append(out, e.Title)
	}
	return out
}

func (env *testEnv) hasEvent(substr string) bool {
	for _, e := range env.events {
		if strings.Contains(e.Title, substr) || strings.Contains(e.Detail, substr) {
			return true
		}
	}
	return false
}

func TestEventsNeverLeakSecrets(t *testing.T) {
	env := newTestEnv(t)
	req := env.req()
	req.WebPassword = "SuperSecretAdmin!"
	req.TelnetPassword = "TelnetSecret!"
	env.web.password = req.WebPassword

	if _, err := SetTelnet(context.Background(), req, env.deps, true, env.emit()); err != nil {
		t.Fatalf("SetTelnet: %v", err)
	}
	for _, e := range env.events {
		for _, secret := range []string{req.WebPassword, req.TelnetPassword} {
			if strings.Contains(e.Title, secret) || strings.Contains(e.Detail, secret) {
				t.Fatalf("event leaked a secret: %+v", e)
			}
		}
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"password=abc123 rest": "password=*** rest",
		"TS_UPwd=secret":       "TS_UPwd=***",
		"plain text":           "plain text",
		"":                     "",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAssetsMatchRouterScripts(t *testing.T) {
	// The embedded scripts must stay byte-identical to the router sources so a
	// companion install can never ship a drifted lifecycle script.
	routerDir := "../../../src/zteplus/scripts"
	cases := []struct {
		name     string
		embedded []byte
	}{
		{"init.sh", InitScript()},
		{"zteplus-watchdog-cleanup.sh", WatchdogScript()},
	}
	for _, tc := range cases {
		want, err := os.ReadFile(path.Join(routerDir, tc.name))
		if err != nil {
			t.Skipf("router scripts not available in this checkout: %v", err)
		}
		if !bytes.Equal(tc.embedded, want) {
			t.Fatalf("%s drifted from the router source (embedded %d bytes, router %d bytes, embedded sha=%s router sha=%s)",
				tc.name, len(tc.embedded), len(want), AssetDigest(tc.embedded), AssetDigest(want))
		}
	}
}

func TestPlanBudget(t *testing.T) {
	if budgetItems["daemon"] != 3565158 {
		t.Fatalf("daemon budget = %d, want 3565158", budgetItems["daemon"])
	}
	ok := PlanBudget(20*MiB, 0)
	if !ok.OK {
		t.Fatalf("20 MiB free should pass: %+v", ok)
	}
	if ok.Floor != FlashFloorBytes {
		t.Fatalf("floor = %d, want %d", ok.Floor, FlashFloorBytes)
	}
	// ZTEPlus-only mode (no proxy core) fits comfortably in 7 MiB with >= 2.5 MiB floor.
	tight := PlanBudget(7*MiB, 0)
	if !tight.OK {
		t.Fatalf("7 MiB free for zteplus-only should pass: %+v", tight)
	}
	if _, hasCore := tight.Items["core"]; hasCore {
		t.Fatalf("zteplus-only budget must not include proxy core: %+v", tight.Items)
	}
	// A large panel must be counted.
	bigPanel := PlanBudget(20*MiB, 14*MiB)
	if bigPanel.Items["panel"] != 14*MiB {
		t.Fatalf("panel item = %d", bigPanel.Items["panel"])
	}
	if bigPanel.OK {
		t.Fatalf("a 14 MiB panel should not fit in 20 MiB with the other items: %+v", bigPanel)
	}
	// The floor is a hard boundary, not a "just barely" threshold.
	edge := PlanBudget(bigPanel.Total+FlashFloorBytes, 14*MiB)
	if !edge.OK || edge.FreeAfter != FlashFloorBytes {
		t.Fatalf("exactly at the floor must pass: %+v", edge)
	}
	under := PlanBudget(edge.Total+FlashFloorBytes-1, 14*MiB)
	if under.OK {
		t.Fatalf("one byte under the floor must fail: %+v", under)
	}
}

func TestParsePluginInfoFailsClosed(t *testing.T) {
	if _, err := parsePluginInfo(""); err != nil {
		t.Fatalf("empty output should be an empty table: %v", err)
	}
	if _, err := parsePluginInfo("garbage output"); err == nil {
		t.Fatal("parsePluginInfo accepted non-table output")
	}
	rows, err := parsePluginInfo(`<Tbl name="PluginInfo" RowCount="2">
<Row No="0"><DM name="ID" val="uu"/><DM name="StartCMD" val="/bin/sh /apps/apps/uu/start.sh"/></Row>
<Row No="1"><DM name="ID" val="wanchen"/></Row>
</Tbl>`)
	if err != nil {
		t.Fatalf("parsePluginInfo: %v", err)
	}
	if len(rows) != 2 || rows[0].ID != "uu" || rows[1].ID != "wanchen" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestResolvePluginRowRefusesStartCMDDrift(t *testing.T) {
	rows := []PluginInfoRow{{Row: 2, ID: "ssh32", StartCMD: "/bin/sh /somebody/else/start.sh"}}
	if _, err := resolvePluginRow(rows, "ssh32"); err == nil {
		t.Fatal("resolvePluginRow accepted a drifted StartCMD")
	}
	good := []PluginInfoRow{{Row: 3, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32")}}
	row, err := resolvePluginRow(good, "ssh32")
	if err != nil || row == nil || row.Row != 3 {
		t.Fatalf("resolvePluginRow = %+v, %v", row, err)
	}
	if row, err := resolvePluginRow(nil, "ssh32"); err != nil || row != nil {
		t.Fatalf("resolvePluginRow(nil) = %+v, %v", row, err)
	}
}

func TestAssertStockRowsUntouched(t *testing.T) {
	before := []PluginInfoRow{{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh"}}
	after := []PluginInfoRow{{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh"}, {Row: 1, ID: "zteplus"}}
	if err := assertStockRowsUntouched(before, after); err != nil {
		t.Fatalf("stock guard rejected a clean table: %v", err)
	}
	if err := assertStockRowsUntouched(before, nil); err == nil {
		t.Fatal("stock guard accepted a deleted vendor row")
	}
	mutated := []PluginInfoRow{{Row: 0, ID: "uu", StartCMD: "/bin/sh /other/start.sh"}}
	if err := assertStockRowsUntouched(before, mutated); err == nil {
		t.Fatal("stock guard accepted a modified vendor row")
	}
}

func TestDFAndBadBlocksParsing(t *testing.T) {
	sh := newFakeShell()
	sh.freeBytes = 12 * MiB
	free, err := dfBytes(context.Background(), sh, PluginRoot)
	if err != nil {
		t.Fatalf("dfBytes: %v", err)
	}
	if free != 12*MiB {
		t.Fatalf("free = %d, want %d", free, 12*MiB)
	}
	// Wrapped long filesystem path (5 fields on the continuation line).
	sh.commands["df -k '/Plugin' 2>/dev/null"] = fakeResult{
		stdout: "Filesystem           1K-blocks      Used Available Use% Mounted on\n" +
			"/dev/ubi0_very_long_plugin_volume_name\n" +
			"                         30720     12288     18432  40% /Plugin\n",
	}
	wrappedFree, err := dfBytes(context.Background(), sh, PluginRoot)
	if err != nil {
		t.Fatalf("dfBytes(wrapped): %v", err)
	}
	if wrappedFree != 18432*1024 {
		t.Fatalf("wrapped free = %d, want %d", wrappedFree, 18432*1024)
	}
	sh.badBlocks = 2
	bad, err := badBlocks(context.Background(), sh)
	if err != nil {
		t.Fatalf("badBlocks: %v", err)
	}
	if bad != 2 {
		t.Fatalf("bad blocks = %d", bad)
	}
}

func TestWriteAndVerifyManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(path.Join(dir, "config.bin"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest, size, err := FileDigest(path.Join(dir, "config.bin"))
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		Host:      "192.168.5.1",
		ProfileID: "be5100",
		Files:     []ManifestEntry{{Path: "config.bin", Size: size, SHA256: digest}},
	}
	if err := WriteManifest(dir, m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	if err := VerifyManifest(dir); err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
	// Tamper and re-verify.
	if err := os.WriteFile(path.Join(dir, "config.bin"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(dir); err == nil {
		t.Fatal("VerifyManifest accepted a tampered file")
	}
	// A manifest with no files is rejected.
	empty := t.TempDir()
	if err := WriteManifest(empty, Manifest{}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(empty); err == nil {
		t.Fatal("VerifyManifest accepted an empty manifest")
	}
}

func TestRandomPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		pw, err := randomPassword(20)
		if err != nil {
			t.Fatalf("randomPassword: %v", err)
		}
		if len(pw) != 20 {
			t.Fatalf("length = %d", len(pw))
		}
		if seen[pw] {
			t.Fatalf("duplicate password %q", pw)
		}
		seen[pw] = true
		for _, r := range pw {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("password contains a non-printable byte")
			}
		}
	}
}

func TestResolveProfile(t *testing.T) {
	if _, err := resolveProfile(""); err != nil {
		t.Fatalf("resolveProfile(\"\"): %v", err)
	}
	if _, err := resolveProfile("be5100"); err != nil {
		t.Fatalf("resolveProfile(be5100): %v", err)
	}
	if _, err := resolveProfile("sr7410"); err != nil {
		t.Fatalf("resolveProfile(sr7410): %v", err)
	}
	if _, err := resolveProfile("nope"); err == nil {
		t.Fatal("resolveProfile accepted an unknown profile")
	}
}

func TestBuildConfigJSON(t *testing.T) {
	data, err := buildConfigJSON(InstallOptions{Mode: "bypass"}, "192.168.1.1", "api-secret-123", "ha-token-456", "V1.0.0.4B8.8000", "")
	if err != nil {
		t.Fatalf("buildConfigJSON: %v", err)
	}
	var cfg map[string]any
	if err := jsonUnmarshal(data, &cfg); err != nil {
		t.Fatalf("config is not valid json: %v", err)
	}
	if cfg["model_name"] != "BE5100 / ZXSLC SR7100" {
		t.Fatalf("default model_name = %v", cfg["model_name"])
	}
	if _, hasCore := cfg["core"]; hasCore {
		t.Fatalf("de-proxied config must not emit core block: %+v", cfg["core"])
	}
	srData, err := buildConfigJSON(InstallOptions{Mode: "bypass"}, "192.168.5.1", "api-secret-123", "ha-token-456", "V1.0.0.7B4.8000", "BE7200 Pro+ / ZXSLC SR7410")
	if err != nil {
		t.Fatalf("buildConfigJSON(sr7410): %v", err)
	}
	var srCfg map[string]any
	if err := jsonUnmarshal(srData, &srCfg); err != nil {
		t.Fatalf("sr7410 config is not valid json: %v", err)
	}
	if srCfg["model_name"] != "BE7200 Pro+ / ZXSLC SR7410" {
		t.Fatalf("sr7410 model_name = %v", srCfg["model_name"])
	}
	if cfg["listen"] != "0.0.0.0:9099" {
		t.Fatalf("listen = %v", cfg["listen"])
	}
	dp := cfg["dataplane"].(map[string]any)
	auth := cfg["auth"].(map[string]any)
	if dp["bind_address"] != "192.168.1.1" || dp["lan_cidr"] != "192.168.1.0/24" {
		t.Fatalf("derived bind/cidr = %v / %v, want 192.168.1.1 / 192.168.1.0/24", dp["bind_address"], dp["lan_cidr"])
	}
	if auth["ha_token"] != "ha-token-456" {
		t.Fatalf("auth.ha_token = %v", auth["ha_token"])
	}
	plugins := cfg["plugins"].(map[string]any)
	if plugins["flash_floor_bytes"].(float64) != FlashFloorBytes {
		t.Fatalf("flash floor = %v", plugins["flash_floor_bytes"])
	}
	if auth["require_signature"] != true {
		t.Fatal("require_signature must default to true")
	}
	// Non-IPv4 host without br0 detection must fail instead of silently assuming 192.168.5.0/24.
	if _, err := buildConfigJSON(InstallOptions{Mode: "bypass"}, "router.local", "s", "t", "f", ""); err == nil {
		t.Fatal("expected buildConfigJSON to reject non-IPv4 hostname without detected br0 CIDR")
	}
	// Trusted keys are only added when supplied.
	withKeys, err := buildConfigJSON(InstallOptions{TrustedCPKKeys: []string{"abc"}}, "192.168.5.1", "s", "t", "f", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(withKeys), "trusted_ed25519_keys") {
		t.Fatal("trusted keys were not written")
	}
}

func TestReleaseManifestPick(t *testing.T) {
	m := releaseManifest{Version: "0.4.0", Files: []releaseEntry{
		{Name: "zteplus.xz", Kind: "zteplus", SHA256: "aa", URL: "https://x/zteplus.xz"},
		{Name: "zteplus-lite-arm5.xz", Kind: "zteplus-lite", SHA256: "bb", URL: "https://x/zteplus-lite-arm5.xz"},
	}}
	if e, ok := m.pick("zteplus"); !ok || e.Name != "zteplus.xz" {
		t.Fatalf("pick(zteplus) = %+v", e)
	}
	if e, ok := m.pick("zteplus-lite"); !ok || e.Name != "zteplus-lite-arm5.xz" {
		t.Fatalf("pick(zteplus-lite) = %+v", e)
	}
	if _, ok := m.pick("panel"); ok {
		t.Fatal("pick(panel) should miss")
	}
	// Fallback by file name for an older manifest without Kind.
	legacy := releaseManifest{Files: []releaseEntry{{Name: "zteplus.xz", URL: "u"}}}
	if e, ok := legacy.pick("zteplus"); !ok || e.URL != "u" {
		t.Fatalf("legacy pick = %+v", e)
	}
}
