package main

import "os/exec"

func g() {
	exec.Command("ls").Run()
}
