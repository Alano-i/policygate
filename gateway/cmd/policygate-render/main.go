package main

import (
	"fmt"
	"io"
	"os"

	"policygate/gateway/pkg/render"
)

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read render request")
		os.Exit(1)
	}
	out, err := render.Render(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err = os.Stdout.Write(out); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write render response")
		os.Exit(1)
	}
}
