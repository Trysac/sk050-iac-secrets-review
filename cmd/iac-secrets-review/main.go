package main

import (
	"os"

	"github.com/Trysac/sk050-iac-secrets-review"
)

func main() {
	os.Exit(iacsecretsreview.RunCLI(os.Args[1:], os.Stdout, os.Stderr))
}
