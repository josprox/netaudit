//go:build !windows

package main

import "os/exec"

func hideConsole() {}

func hideChildWindow(cmd *exec.Cmd) {}
