package main

import (
	"os"

	"policygate/gateway/internal/gateway"
)

// Preserve -ldflags "-X main.version=...".
var version = "2.1.0"

func main() {
	gateway.Version = version
	os.Exit(gateway.Run(os.Args[1:]))
}
