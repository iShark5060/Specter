//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	logMu   sync.Mutex
	logF    *os.File
	logName string
)

func openLog() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logName = filepath.Join(filepath.Dir(exe), "specter.log")
	f, err := os.OpenFile(logName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		logName = ""
		return
	}
	logF = f
}

func closeLog() {
	logMu.Lock()
	defer logMu.Unlock()
	if logF != nil {
		logF.Close()
		logF = nil
	}
}

func logf(format string, args ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	if logF == nil {
		return
	}
	fmt.Fprintf(logF, "%s %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
	logF.Sync()
}
