package flashguard

import "testing"

func TestBudget(t *testing.T) {
	for _, c := range []struct {
		free, size int64
		want       bool
	}{
		{Floor - 1, 0, false}, {Floor, 1, false}, {Floor + 5*4096, 4096, true}, {Floor + 5*4096, 4097, false}, {Floor + 5*4096 - 1, 1, false}, {Floor + 5*4096, 1 << 62, false}, {Floor + 5*4096, -1, false},
	} {
		if fits(c.free, c.size, 4096) != c.want {
			t.Fatal(c)
		}
	}
	if mount("/Plugin/x") != "/Plugin" || mount("/status/x") != "/status" || mount("/Plugin/../tmp/x") != "" || mount("/Plugin2/x") != "" {
		t.Fatal("mount")
	}
}
