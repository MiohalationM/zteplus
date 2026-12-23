//go:build !linux

package flashguard

func Guard(string, int64) (func(), error) { return noop, nil }
func Check(string, int64) error           { return nil }
