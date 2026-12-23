package devmock

import (
	"testing"

	"zteplus/internal/model"
)

func TestStatusIsBypassMode(t *testing.T) {
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	st := b.Status()
	if st.Mode != model.ModeBypass {
		t.Fatalf("mode=%q, want bypass", st.Mode)
	}
	if st.IPv4Proxy {
		t.Fatal("IPv4Proxy must be false without built-in proxy")
	}
}
