//go:build !linux

package core

import "fmt"

func MemoryCgroupMount() string { return "" }

func verifyCgroupMemoryMount(root string) error {
	return fmt.Errorf("cgroup v1 memory mount unavailable for %s on non-linux host", root)
}
