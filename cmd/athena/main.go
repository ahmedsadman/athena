// Command athena is a single-user self-hosted secrets manager.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

const usage = "usage: athena <serve|keygen|set-password|disable-2fa|backup|version>"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
	case "serve", "keygen", "set-password", "disable-2fa", "backup":
		fmt.Println("not implemented")
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	return 0
}
