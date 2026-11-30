// spawn `viper-cli get <ref>` and write the secret byte-exact to stdout.
// Usage: go run get.go <bookmark-id>/<record-name>
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run get.go <bookmark-id>/<record-name>")
		os.Exit(2)
	}
	cmd := exec.Command("viper-cli", "get", os.Args[1])
	cmd.Env = append(os.Environ(), "VIPER_CLIENT_NAME=example-go")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		os.Stderr.Write(stderr.Bytes())
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "cannot spawn viper-cli: %v\n", err)
		os.Exit(1)
	}
	os.Stdout.Write(stdout.Bytes()) // secret verbatim, byte-exact (ADR-0004: no cli-added newline)
}
