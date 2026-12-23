package static

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// background runs cmd at low priority and without a window.
func background(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.BELOW_NORMAL_PRIORITY_CLASS | windows.CREATE_NO_WINDOW}
}
