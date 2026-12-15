//go:build !windows

package scan

import (
	"context"
	"net"
)

func realPing(context.Context, net.IP) pingResult { return pingResult{} }

func realMAC(net.IP) string { return "" }
