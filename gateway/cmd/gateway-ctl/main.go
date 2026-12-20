package main

import (
	"os"

	"policygate/gateway/internal/gateway"
)

// Preserve -ldflags "-X main.version=...".
var version = "2.0.1"

func main() {
	gateway.Version = version
	os.Exit(gateway.Run(os.Args[1:]))
}
