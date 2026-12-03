# iac-secrets-review

[![Go Reference](https://pkg.go.dev/badge/github.com/Trysac/sk050-iac-secrets-review.svg)](https://pkg.go.dev/github.com/Trysac/sk050-iac-secrets-review)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Trysac/sk050-iac-secrets-review/actions/workflows/ci.yml/badge.svg)](https://github.com/Trysac/sk050-iac-secrets-review/actions/workflows/ci.yml)

Find secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs only; never prints, copies or logs a secret value

## Problem

Describe in two or three sentences the concrete problem this utility solves, who hits it, and what
they do today without it. Replace this paragraph when the first real feature lands.

## Install

```sh
go get github.com/Trysac/sk050-iac-secrets-review
```

Requires Go 1.23 or newer. No dependencies outside the standard library.

## Usage

```go
package main

import (
	"errors"
	"fmt"

	"github.com/Trysac/sk050-iac-secrets-review"
)

func main() {
	// Normalize trims surrounding whitespace and lower-cases the text.
	out, _ := iacsecretsreview.Normalize("  Hello World ")
	fmt.Println(out) // -> "hello world"

	// Blank input is rejected explicitly instead of returning an empty string.
	if _, err := iacsecretsreview.Normalize("   "); errors.Is(err, iacsecretsreview.ErrBlank) {
		fmt.Println("rejected:", err)
	}
}
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) and [decisions](docs/decisions/)
- [Testing](docs/TESTING.md) and [security](docs/SECURITY.md)
- [Project record](docs/PROJECT.md) and [stack](docs/STACK.md)
- [Changelog](CHANGELOG.md) and [contributing guide](CONTRIBUTING.md)

## License

[MIT](LICENSE) (c) 2026 Miguel Gomez
