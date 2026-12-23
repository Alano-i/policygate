//go:build !unix

package routetrace

import "os/exec"

func isolate(cmd *exec.Cmd) {}
