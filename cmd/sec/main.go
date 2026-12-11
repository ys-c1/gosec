package main

import (
	"fmt"
	"os"

	"gosec/internal/perm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gosec demo")
		os.Exit(2)
	}
	fmt.Printf("%o\n", perm.Apply(0o666, 0o022))
}
