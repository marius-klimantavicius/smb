// Command username_uppercase_oracle records Go's simple uppercase mapping.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

func main() {
	ranges := flag.Bool("ranges", false, "emit the non-ASCII C# mapping ranges")
	flag.Parse()
	if (runtime.Version() != "go1.22.2" && runtime.Version() != "go1.26.0") || unicode.Version != "15.0.0" {
		panic("use Go 1.22.2 or 1.26.0 with Unicode 15.0.0")
	}
	if *ranges {
		for _, r := range unicode.CaseRanges {
			delta := r.Delta[unicode.UpperCase]
			if r.Hi < utf8.RuneSelf || delta == 0 {
				continue
			}
			start, step := r.Lo, 1
			if delta == unicode.UpperLower {
				start, step, delta = r.Lo+1, 2, -1
			}
			fmt.Printf("        (0x%04X, 0x%04X, %d, %d),\n", start, r.Hi, step, delta)
		}
		return
	}

	var scalars strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		if (r < 0x10000) != (unicode.ToUpper(r) < 0x10000) {
			panic(fmt.Sprintf("uppercasing %U changes its UTF-16 width", r))
		}
		scalars.WriteRune(r)
	}
	fmt.Printf("%X\n", sha256.Sum256([]byte(strings.ToUpper(scalars.String()))))
}
