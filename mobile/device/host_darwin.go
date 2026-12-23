package device

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"golang.org/x/sys/unix"
)

func detectAccel() mobile.AccelStatus {
	if v, err := unix.SysctlUint32("kern.hv_support"); err == nil && v == 1 {
		return mobile.AccelStatus{OK: true, Kind: "hvf", Detail: "Hypervisor.framework"}
	}
	return mobile.AccelStatus{Detail: "This Mac does not offer Hypervisor.framework, so the emulator cannot run at a usable speed (a macOS virtual machine usually lacks it)."}
}

func EnableAccel(context.Context) (bool, string, error) {
	st := detectAccel()
	if st.OK {
		return false, "Hardware acceleration is already on.", nil
	}
	return false, "", errors.New(st.Detail)
}

func freeRAM() uint64 {
	out, err := exec.Command("/usr/bin/vm_stat").Output()
	if err != nil {
		return 0
	}
	return parseVMStat(string(out))
}

func procAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// killUnder ends processes whose program file lies under dir: leftovers of an
// earlier ARCANE run. Nothing outside ARCANE's own folder can match.
func killUnder(dir string) int {
	dir = realDir(dir)
	out, err := exec.Command("/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		id, exe, ok := strings.Cut(strings.TrimSpace(line), " ")
		pid, err := strconv.Atoi(id)
		if ok && err == nil && pid > 1 && strings.HasPrefix(strings.TrimSpace(exe), dir) && syscall.Kill(pid, syscall.SIGKILL) == nil {
			n++
		}
	}
	if n > 0 {
		time.Sleep(300 * time.Millisecond)
	}
	return n
}
