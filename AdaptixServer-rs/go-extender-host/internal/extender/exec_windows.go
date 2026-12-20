//go:build windows

package extender

import "os/exec"

func configureCmdGroup(_ *exec.Cmd) {}

func killCmdGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
