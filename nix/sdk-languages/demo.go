// The Go SDK's calls, for checks.sdk-languages.
package main

import falsim "github.com/semistrict/falsim/sdk/go"

func main() {
	falsim.TestBegin("go demo")
	falsim.Always(true, "go-holds", "")
	for i := 0; i < 2; i++ {
		falsim.Always(false, "go-fails", "%s said so", "go")
	}
	falsim.Sometimes(false, "go-sometimes")
	falsim.Unreachable("go-unreachable", "reached")
	falsim.TestEnd("go demo", falsim.Fail)
}
