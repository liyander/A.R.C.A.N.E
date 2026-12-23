package device

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

func detectAccel() mobile.AccelStatus {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return mobile.AccelStatus{OK: true, Kind: "kvm", Detail: "KVM"}
	}
	if os.IsPermission(err) {
		return mobile.AccelStatus{Detail: "The user running ARCANE may not use KVM. Run \"sudo gpasswd -a $USER kvm\", sign out and in again, then restart ARCANE."}
	}
	return mobile.AccelStatus{Detail: "KVM is not available. Turn on Intel VT-x or AMD-V in the BIOS/UEFI settings (or nested virtualization for a virtual machine) and load the kvm module. In a container, pass --device /dev/kvm."}
}

func EnableAccel(context.Context) (bool, string, error) {
	st := detectAccel()
	if st.OK {
		return false, "Hardware acceleration is already on.", nil
	}
	return false, "", errors.New(st.Detail)
}

func freeRAM() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if v, ok := strings.CutPrefix(sc.Text(), "MemAvailable:"); ok {
			kb, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			return kb << 10
		}
	}
	return 0
}

func procAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

// killUnder ends processes whose program file lies under dir: leftovers of an
// earlier ARCANE run. Nothing outside ARCANE's own folder can match.
func killUnder(dir string) int {
	dir = realDir(dir)
	links, _ := filepath.Glob("/proc/[0-9]*/exe")
	n := 0
	for _, l := range links {
		exe, err := os.Readlink(l)
		if err != nil || !strings.HasPrefix(exe, dir) {
			continue
		}
		pid, _ := strconv.Atoi(strings.Split(l, "/")[2])
		if pid > 1 && syscall.Kill(pid, syscall.SIGKILL) == nil {
			n++
		}
	}
	if n > 0 {
		time.Sleep(300 * time.Millisecond)
	}
	return n
}
