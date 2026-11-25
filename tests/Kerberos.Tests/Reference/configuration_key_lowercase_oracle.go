// Command configuration_key_lowercase_oracle records Go's simple lowercase mapping.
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
	if runtime.Version() != "go1.22.2" || unicode.Version != "15.0.0" {
		panic("use Go 1.22.2 with Unicode 15.0.0")
	}
	if *ranges {
		for _, r := range unicode.CaseRanges {
			delta := r.Delta[unicode.LowerCase]
			if r.Hi < utf8.RuneSelf || delta == 0 {
				continue
			}
			step := 1
			if delta == unicode.UpperLower {
				step, delta = 2, 1
			}
			fmt.Printf("        (0x%04X, 0x%04X, %d, %d),\n", r.Lo, r.Hi, step, delta)
		}
		return
	}

	var scalars strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		if (r < 0x10000) != (unicode.ToLower(r) < 0x10000) {
			panic(fmt.Sprintf("lowercasing %U changes its UTF-16 width", r))
		}
		scalars.WriteRune(r)
	}
	fmt.Printf("%X\n", sha256.Sum256([]byte(strings.ToLower(scalars.String()))))
}
