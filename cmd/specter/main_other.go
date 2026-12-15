//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "Specter is a Windows program. From here, build it with:")
	fmt.Fprintln(os.Stderr, "  GOOS=windows GOARCH=amd64 go build -o specter.exe ./cmd/specter")
	os.Exit(1)
}
