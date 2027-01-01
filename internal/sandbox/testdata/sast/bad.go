package main

import (
	"crypto/md5"
	"net/http"
	"os/exec"
)

func f(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", r.URL.Query().Get("c")).Run()
	md5.New()
}
