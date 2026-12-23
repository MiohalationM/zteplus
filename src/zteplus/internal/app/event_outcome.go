package app

// Errors can contain credentials and request data. The event stream records
// only the outcome of an operation and a code selected by the host.
func (a *App) recordOutcome(kind string, err error) {
	result := "success"
	if err != nil {
		result = "failed"
	}
	a.recordEvent(kind, result)
}
