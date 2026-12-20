// The Go SDK's calls, for checks.sdk-languages.
package main

import falsum "github.com/semistrict/falsum/sdk/go"

func main() {
	falsum.TestBegin("go demo")
	falsum.Always(true, "go-holds", "")
	for i := 0; i < 2; i++ {
		falsum.Always(false, "go-fails", "%s said so", "go")
	}
	falsum.Sometimes(false, "go-sometimes")
	falsum.Unreachable("go-unreachable", "reached")
	falsum.TestEnd("go demo", falsum.Fail)
}
