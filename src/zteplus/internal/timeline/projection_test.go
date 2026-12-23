package timeline

import (
	"encoding/json"
	"testing"
)

func TestVerifyRequiresUnambiguousProjection(t *testing.T) {
	var l Log
	l.Append("system.start", "success")
	root := l.Append("plugin.install", "pending")
	l.Follow(root, "plugin.install", "success")
	for _, mutate := range []func([]byte) []byte{
		func(in []byte) []byte { return append([]byte(`{"actor":"system",`), in[1:]...) },
		func(in []byte) []byte { return append([]byte(`{"private":1,`), in[1:]...) },
		func(in []byte) []byte {
			var b Body
			_ = json.Unmarshal(in, &b)
			b.OperationID = "1"
			out, _ := json.Marshal(b)
			return out
		},
	} {
		a := l.Export()
		last := &a.Entries[2]
		last.Raw = mutate(last.Raw)
		var prev digest
		for i := range a.Entries {
			prev = chain(prev, a.Entries[i].Raw)
		}
		last.Digest = prev.text()
		a.LatestDigest = last.Digest
		if Verify(a) == nil {
			t.Fatal("ambiguous event projection accepted")
		}
	}
}
