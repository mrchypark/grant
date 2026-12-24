package main

import (
	"context"
	"fmt"
	"os"

	"github.com/mrchypark/grant/internal/grant"
)

func commandLine(ctx context.Context) (bool, error) {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("v0.20.0")
		return true, nil
	}
	if len(os.Args) == 1 {
		return false, nil
	}
	if os.Args[1] == "restore-local-storage" {
		if len(os.Args) != 2 {
			return true, fmt.Errorf("usage: grant restore-local-storage")
		}
		cfg, err := grant.ConfigFromEnv()
		if err != nil {
			return true, err
		}
		if err := grant.RestoreLocalStorage(ctx, cfg); err != nil {
			return true, err
		}
		_, err = fmt.Fprintln(os.Stdout, "Grant local storage recovery completed")
		return true, err
	}
	return true, fmt.Errorf("unknown command %s", os.Args[1])
}
