// SPDX-License-Identifier: AGPL-3.0-only

// Lệnh crewduva chạy plugin từ dòng lệnh; API và worker sẽ dùng chung engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/maiductuan/crewduva-scan/internal/engine"
	"github.com/maiductuan/crewduva-scan/internal/plugin"
	"github.com/maiductuan/crewduva-scan/internal/sandbox"
)

func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("cách dùng: crewduva plugins | crewduva scan [-authorized] <plugin> <mục tiêu>")
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	dir := flags.String("plugins", "plugins", "thư mục plugin")
	flags.BoolVar(&sandbox.AllowPull, "pull", false, "cho phép tải image plugin còn thiếu")
	authorized := flags.Bool("authorized", false, "tôi được phép quét chủ động mục tiêu này")
	if err := flags.Parse(os.Args[2:]); err != nil {
		return err
	}
	all, err := plugin.Load(*dir)
	if err != nil {
		return err
	}
	switch os.Args[1] {
	case "plugins":
		for _, p := range plugin.Sorted(all) {
			fmt.Printf("%-16s %-7s %-8s %-11s %s\n", p.ID, p.Target, p.Mode, p.License, p.Name)
		}
		return nil
	case "scan":
		if flags.NArg() != 2 {
			return fmt.Errorf("cần <plugin> và <mục tiêu>")
		}
		p := all[flags.Arg(0)]
		if p == nil {
			return fmt.Errorf("không có plugin %q", flags.Arg(0))
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		found, err := engine.New().Scan(ctx, p, flags.Arg(1), *authorized, sandbox.Options{})
		if errors.Is(err, engine.ErrIncomplete) {
			fmt.Fprintln(os.Stderr, "cảnh báo:", err)
		} else if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(found)
	}
	return fmt.Errorf("lệnh không có: %s", os.Args[1])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lỗi:", err)
		os.Exit(1)
	}
}
