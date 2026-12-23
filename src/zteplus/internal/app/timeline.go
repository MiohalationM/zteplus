package app

import "zteplus/internal/timeline"

// recordEvent accepts only the host's fixed vocabulary. No request strings,
// error details, opaque IDs or plugin output enter the timeline.
func (a *App) recordEvent(kind, result string) {
	a.events.Start(a.started)
	origin := "host"
	switch kind {
	case "automation.alert", "automation.sample", "automation.deliver":
		origin = "automation"
	case "automation.save":
		origin = "panel"
	}
	a.events.Record(timeline.Ref{}, kind, result, origin)
	a.triggerResult(kind, result)
}

// A related pair can be followed across interleaved operations. Correlation
// is process-local, and never derives from a request, client or plugin ID.
func (a *App) beginOperation(kind, origin string) func(error) {
	finish := a.operationResult(kind, origin)
	return func(err error) {
		if err != nil {
			finish("failed")
		} else {
			finish("success")
		}
	}
}

func (a *App) operationResult(kind, origin string) func(string) {
	a.events.Start(a.started)
	ref := a.events.Record(timeline.Ref{}, kind, "pending", origin)
	return func(result string) {
		if ref.Sequence() != 0 && a.events.Record(ref, kind, result, origin).Sequence() != 0 {
			a.triggerResult(kind, result)
		}
	}
}

func (a *App) triggerResult(kind, result string) {
	switch {
	case kind == "plugin.exit" && result == "failed":
		a.queueTrigger("plugin_exit")
	case kind == "dns.switch" && result == "success":
		a.queueTrigger("dns_switch")
	case kind == "snapshot.restore" && result == "success":
		a.queueTrigger("snapshot_restore")
	}
}

func (a *App) TimelinePage(limit int, cursor string) (timeline.Page, error) {
	a.events.Start(a.started)
	return a.events.Page(limit, cursor)
}

func (a *App) TimelineExport() timeline.Archive {
	a.events.Start(a.started)
	return a.events.Export()
}
