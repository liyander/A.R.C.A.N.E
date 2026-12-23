package device

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"golang.org/x/sys/windows"
)

var (
	modWinHv       = windows.NewLazySystemDLL("WinHvPlatform.dll")
	procWHvCap     = modWinHv.NewProc("WHvGetCapability")
	modKernel32    = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMem  = modKernel32.NewProc("GlobalMemoryStatusEx")
	procCPUFeature = modKernel32.NewProc("IsProcessorFeaturePresent")
)

const exeSuffix = ".exe"

// detectAccel asks the Windows Hypervisor Platform, the only accelerator that
// needs no driver of its own.
func detectAccel() mobile.AccelStatus {
	if modWinHv.Load() == nil && procWHvCap.Find() == nil {
		var present, written uint32
		hr, _, _ := procWHvCap.Call(0 /* WHvCapabilityCodeHypervisorPresent */, uintptr(unsafe.Pointer(&present)), 4, uintptr(unsafe.Pointer(&written)))
		if hr == 0 && present != 0 {
			return mobile.AccelStatus{OK: true, Kind: "whpx", Detail: "Windows Hypervisor Platform"}
		}
	}
	const virtFirmwareEnabled = 21
	if on, _, _ := procCPUFeature.Call(virtFirmwareEnabled); on == 0 {
		return mobile.AccelStatus{Detail: "CPU virtualization is turned off. Turn on Intel VT-x or AMD-V (SVM) in the computer's BIOS/UEFI settings, then come back here."}
	}
	return mobile.AccelStatus{CanFix: true, Detail: "The Windows Hypervisor Platform feature is off. ARCANE can turn it on; Windows asks for permission and needs a restart."}
}

// EnableAccel turns on the Windows Hypervisor Platform. Windows shows its own
// administrator prompt, so nothing happens without the operator's consent.
func EnableAccel(ctx context.Context) (reboot bool, detail string, err error) {
	st := detectAccel()
	if st.OK {
		return false, "Hardware acceleration is already on.", nil
	}
	if !st.CanFix {
		return false, "", errors.New(st.Detail)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return false, "", err
	}
	script := `$ErrorActionPreference='Stop'; try { $p = Start-Process -FilePath '` + filepath.Join(sys, "dism.exe") +
		`' -ArgumentList '/online','/enable-feature','/featurename:HypervisorPlatform','/all','/norestart' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode } catch { exit 1223 }`
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	runErr := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		code = ee.ExitCode()
	} else if runErr != nil {
		return false, "", runErr
	}
	switch code {
	case 0:
		if detectAccel().OK {
			return false, "Hardware acceleration is on.", nil
		}
		return true, "The Windows Hypervisor Platform is on. Restart Windows to finish.", nil
	case 3010:
		return true, "The Windows Hypervisor Platform is on. Restart Windows to finish.", nil
	case 1223:
		return false, "", errors.New("the administrator prompt was declined")
	}
	return false, "", errors.New("Windows could not turn on the Hypervisor Platform. Turn on \"Windows Hypervisor Platform\" under \"Turn Windows features on or off\"")
}

func freeRAM() uint64 {
	var m struct {
		length, load                                                                uint32
		totalPhys, availPhys, totalPage, availPage, totalVirt, availVirt, availExtV uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := procGlobalMem.Call(uintptr(unsafe.Pointer(&m))); ok == 0 {
		return 0
	}
	return m.availPhys
}

func freeDisk(dir string) uint64 {
	p, err := windows.UTF16PtrFromString(existingParent(dir))
	if err != nil {
		return 0
	}
	var free uint64
	if windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil {
		return 0
	}
	return free
}

// childEnvBase is what the emulator needs from the environment. PATH holds
// Windows itself only, so no adb or SDK from elsewhere can be picked up.
func childEnvBase() []string {
	var env []string
	for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "USERPROFILE", "USERNAME", "LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "OS", "COMPUTERNAME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	root := os.Getenv("SystemRoot")
	return append(env, "PATH="+filepath.Join(root, "System32")+";"+root)
}

// proc is a child that cannot outlive ARCANE: it runs in a job object that
// Windows ends together with everything in it when our handle closes, which
// also happens when ARCANE crashes.
type proc struct {
	cmd  *exec.Cmd
	job  windows.Handle
	done chan struct{}
	err  error
}

func startProc(cmd *exec.Cmd) (*proc, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	// Suspended until it is in the job, so it cannot start children outside it.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_SUSPENDED | windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	fail := func(err error) (*proc, error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return fail(err)
	}
	err = windows.AssignProcessToJobObject(job, h)
	windows.CloseHandle(h)
	if err != nil {
		return fail(err)
	}
	if err := resumeProcess(uint32(cmd.Process.Pid)); err != nil {
		return fail(err)
	}
	p := &proc{cmd: cmd, job: job, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		_ = windows.TerminateJobObject(job, 1) // whatever it left behind
		windows.CloseHandle(job)
		close(p.done)
	}()
	return p, nil
}

func (p *proc) kill() {
	select {
	case <-p.done:
	default:
		_ = p.cmd.Process.Kill()
	}
	<-p.done
}

func resumeProcess(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	resumed := false
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			return err
		}
		_, err = windows.ResumeThread(th)
		windows.CloseHandle(th)
		if err != nil {
			return err
		}
		resumed = true
	}
	if !resumed {
		return errors.New("the emulator process has no thread to start")
	}
	return nil
}

// killUnder ends processes whose program file lies under dir: leftovers of an
// earlier ARCANE run. Nothing outside ARCANE's own folder can match.
func killUnder(dir string) int {
	dir = strings.ToLower(filepath.Clean(dir)) + `\`
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)
	n := 0
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pe.ProcessID)
		if err != nil {
			continue
		}
		buf := make([]uint16, 1024)
		size := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil &&
			strings.HasPrefix(strings.ToLower(filepath.Clean(windows.UTF16ToString(buf[:size]))), dir) {
			if windows.TerminateProcess(h, 1) == nil {
				_, _ = windows.WaitForSingleObject(h, 5000)
				n++
			}
		}
		windows.CloseHandle(h)
	}
	return n
}
