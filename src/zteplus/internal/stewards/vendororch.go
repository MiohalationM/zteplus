package stewards

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// VendorStatus is the coexistence view of the stock game accelerators.
type VendorStatus struct {
	UU          VendorProcess `json:"uu"`
	Wanchen     VendorProcess `json:"wanchen"`
	UUPorts     []int         `json:"uu_ports"`
	Conflict    bool          `json:"conflict"`
	Recommended string        `json:"recommended_action,omitempty"`
}

// VendorProcess is one stock vendor process/port set.
type VendorProcess struct {
	Detected bool   `json:"detected"`
	Running  bool   `json:"running"`
	PIDs     []int  `json:"pids,omitempty"`
	Ports    []int  `json:"ports,omitempty"`
	State    string `json:"state"`
}

// VendorOrch detects uuplugin (14554/16363) and wanchen to guarantee peaceful
// coexistence with zteplus's REDIRECT rules.
type VendorOrch struct {
	mu      sync.Mutex
	proc    string
	uuPorts []int
	last    VendorStatus
}

// NewVendorOrch creates a scanner rooted at procRoot (usually /proc).
func NewVendorOrch(procRoot string, uuPorts []int) *VendorOrch {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if len(uuPorts) == 0 {
		uuPorts = []int{14554, 16363}
	}
	return &VendorOrch{proc: procRoot, uuPorts: uuPorts}
}

// Scan walks /proc and the TCP listen tables.
func (v *VendorOrch) Scan() VendorStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := VendorStatus{UUPorts: append([]int(nil), v.uuPorts...)}
	v.scanProcesses(&st)
	listen := v.listenPorts()
	for _, p := range v.uuPorts {
		if listen[p] {
			st.UU.Ports = appendUnique(st.UU.Ports, p)
			st.UU.Detected = true
		}
	}
	st.UU.Running = len(st.UU.PIDs) > 0
	st.Wanchen.Running = len(st.Wanchen.PIDs) > 0
	if st.UU.Running || st.UU.Detected {
		st.UU.State = "coexist"
	} else {
		st.UU.State = "absent"
	}
	if st.Wanchen.Running || st.Wanchen.Detected {
		st.Wanchen.State = "coexist"
	} else {
		st.Wanchen.State = "absent"
	}
	// A pair of resident processes says nothing about whether either
	// accelerator is handling a particular device's traffic.
	if st.UU.Running || st.Wanchen.Running {
		st.Recommended = "使用原厂加速的游戏机可设为纯净直连，跳过代理和 DNS 过滤。"
	}
	v.last = st
	return st
}

// Match the short executable names in one pass. Command arguments can
// include names of other services, e.g. in a diagnostic shell command.
func (v *VendorOrch) scanProcesses(st *VendorStatus) {
	entries, err := os.ReadDir(v.proc)
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(v.proc, entry.Name(), "comm"))
		if err != nil {
			continue
		}
		var service *VendorProcess
		switch strings.ToLower(strings.TrimSpace(string(comm))) {
		case "uuplugin":
			service = &st.UU
		case "wanchen", "owdpts":
			service = &st.Wanchen
		default:
			continue
		}
		service.Detected = true
		service.PIDs = append(service.PIDs, pid)
	}
}

func (v *VendorOrch) listenPorts() map[int]bool {
	ports := map[int]bool{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(v.proc, "net", name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" { // TCP_LISTEN
				continue
			}
			_, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if n, err := strconv.ParseInt(portHex, 16, 32); err == nil {
				ports[int(n)] = true
			}
		}
		_ = f.Close()
	}
	return ports
}

// Last returns the last scan.
func (v *VendorOrch) Last() VendorStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.last
}

func appendUnique(in []int, n int) []int {
	for _, x := range in {
		if x == n {
			return in
		}
	}
	return append(in, n)
}
