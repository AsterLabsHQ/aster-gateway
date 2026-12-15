//go:build !windows

package process

import (
	"os"
	"os/exec"
	"syscall"
)

func prepareSignalTest(*exec.Cmd) {}

func terminationSignal() func() error {
	return func() error {
		return syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}
}
