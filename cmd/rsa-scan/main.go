// Command rsa-scan inventories quantum-vulnerable cryptography.
package main

import (
	"fmt"
	"io"
	"os"
)

// Version is overridable with -ldflags "-X main.Version=...".
var Version = "dev"

const usage = "usage: rsa-scan <scan|report|rules|version> [flags]\n"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "rsa-scan %s\n", Version)
		return 0
	case "scan", "report", "rules":
		fmt.Fprintf(stderr, "rsa-scan %s: not implemented\n", args[0])
		return 1
	default:
		fmt.Fprintf(stderr, "rsa-scan: unknown subcommand %q\n%s", args[0], usage)
		return 2
	}
}
