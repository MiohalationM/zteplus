package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var builtinApplets = map[string]func(){}

func registerBuiltinApplet(name string, fn func()) {
	name = strings.TrimSpace(name)
	if name == "" || fn == nil {
		return
	}
	builtinApplets[name] = fn
}

func builtinAppletNames() []string {
	if len(builtinApplets) == 0 {
		return nil
	}
	names := make([]string, 0, len(builtinApplets))
	for k := range builtinApplets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// maybeDispatchBuiltinApplet handles BusyBox-style symlink invocations and
// explicit --applet calls before flag.Parse() runs in main().
func maybeDispatchBuiltinApplet(args []string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	if len(args) > 0 {
		base := filepath.Base(args[0])
		if fn, ok := builtinApplets[base]; ok {
			fn()
			return true, 0
		}
	}
	if len(args) >= 2 && args[1] == "--applet" {
		if len(args) == 2 {
			fmt.Fprintln(stderr, "usage: zteplus --applet [--list | --has <name> | <name> [args...]]")
			return true, 2
		}
		switch args[2] {
		case "--list":
			for _, name := range builtinAppletNames() {
				fmt.Fprintln(stdout, name)
			}
			return true, 0
		case "--has":
			if len(args) < 4 || args[3] == "" {
				return true, 2
			}
			if _, ok := builtinApplets[args[3]]; ok {
				return true, 0
			}
			return true, 1
		default:
			name := args[2]
			fn, ok := builtinApplets[name]
			if !ok {
				fmt.Fprintf(stderr, "zteplus: unknown applet %q (available: %v)\n", name, builtinAppletNames())
				return true, 127
			}
			origArgs := os.Args
			os.Args = append([]string{name}, args[3:]...)
			defer func() { os.Args = origArgs }()
			fn()
			return true, 0
		}
	}
	return false, 0
}
