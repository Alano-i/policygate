package main

import (
	"os"

	"policygate/gateway/internal/gateway"
)

// Preserve -ldflags "-X main.version=...".
var version = "0.2.0"

func main() {
	gateway.Version = version
	os.Exit(gateway.Run(os.Args[1:]))
}
