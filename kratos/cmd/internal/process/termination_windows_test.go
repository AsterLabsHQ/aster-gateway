package process

import (
	"os"
	"os/exec"
	"syscall"
)

func prepareSignalTest(cmd *exec.Cmd) {
	// Isolate Ctrl+Break from the test runner and its console peers.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

func terminationSignal() func() error {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	if cp, _, _ := kernel.NewProc("GetConsoleCP").Call(); cp == 0 {
		return nil
	}
	return func() error {
		ok, _, err := kernel.NewProc("GenerateConsoleCtrlEvent").Call(syscall.CTRL_BREAK_EVENT, uintptr(os.Getpid()))
		if ok == 0 {
			return err
		}
		return nil
	}
}
