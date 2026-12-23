package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"zteplus/internal/timeline"
)

func TestTimelineRedactsErrorsAndRejectsUnknownInputs(t *testing.T) {
	a := new(App)
	const marker = "synthetic.invalid"
	a.recordEvent(marker, "failed")
	a.recordEvent("plugin.trial", marker)
	a.recordOutcome("plugin.trial", errors.New("failure at "+marker+" / 192.0.2.1 / synthetic config"))
	a.recordOutcome("plugin.discard", nil)
	p, err := a.TimelinePage(10, "")
	if err != nil || len(p.Events) != 2 || p.Events[0].Result != "success" || p.Events[1].Result != "failed" {
		t.Fatal(p, err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	archive := a.TimelineExport()
	if err := timeline.Verify(archive); err != nil {
		t.Fatal(err)
	}
	if archive.Count != 2 || archive.Epoch != p.Epoch {
		t.Fatal(archive.Range)
	}
	for _, item := range archive.Entries {
		raw = append(raw, item.Raw...)
	}
	for _, s := range []string{"synthetic", "192.0.2.1", "failure at", "config"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("request or error detail in timeline")
		}
	}
}

func TestOperationPairAndSourceValidation(t *testing.T) {
	a := new(App)
	end := a.beginOperation("plugin.trial", "panel")
	a.recordEvent("automation.sample", "success")
	end(nil)
	a.beginOperation("plugin.stop", "unexpected-origin")(nil)
	page, err := a.TimelinePage(10, "")
	if err != nil || len(page.Events) != 3 {
		t.Fatal(page, err)
	}
	final, other, start := page.Events[0], page.Events[1], page.Events[2]
	if final.ParentSeq != start.Seq || start.OperationID != final.OperationID || start.Result != "pending" || final.Origin != "panel" || other.Origin != "automation" {
		t.Fatal(page)
	}
	if err := timeline.Verify(a.TimelineExport()); err != nil {
		t.Fatal(err)
	}
}
