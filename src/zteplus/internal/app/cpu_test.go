package app

import (
	"encoding/json"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestCPUProjectionSeparatesOnlineAndAllowed(t *testing.T) {
	status := []byte("Name:\tfixture\nCpus_allowed:\t0001\nCpus_allowed_list:\t0\nMems_allowed_list:\t0\n")
	cpu := cpuProjection([]byte("0-1\n"), status, 1)
	if cpu.Online != "0-1" || cpu.HostAllowed != "0" || cpu.MaxProcs != 1 {
		t.Fatalf("unexpected CPU projection: %+v", cpu)
	}
	body, err := json.Marshal(model.Status{CPU: cpu})
	if err != nil || !strings.Contains(string(body), `"cpu":{"online":"0-1","host_allowed":"0","max_procs":1}`) ||
		strings.Contains(string(body), "fixture") {
		t.Fatal("invalid or unfiltered status response")
	}
	cpu = cpuProjection(nil, []byte("Cpus_allowed_list:\t0,2-3,6\n"), 2)
	if cpu.Online != "" || cpu.HostAllowed != "0,2-3,6" || cpu.MaxProcs != 2 {
		t.Fatalf("allowed cores must never populate unknown online cores: %+v", cpu)
	}
	cpu = cpuProjection([]byte("0-3"), nil, 1)
	if cpu.Online != "0-3" || cpu.HostAllowed != "" {
		t.Fatalf("online cores must never populate unknown process affinity: %+v", cpu)
	}
}

func TestKernelCPUListRejectsInvalidInput(t *testing.T) {
	for _, raw := range []string{"", " ", "01", "+1", "-1", "3-1", "2-2", "1,", "0,0", "2,1",
		"0-2,2-5", "1-4-7", "0-4096", "0\nName: fixture", strings.Repeat("3", 513)} {
		if got := kernelCPUList([]byte(raw)); got != "" {
			t.Errorf("accepted invalid CPU list %q", got)
		}
	}
}
