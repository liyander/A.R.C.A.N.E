//go:build !windows

package static

import "os/exec"

func background(*exec.Cmd) {}
