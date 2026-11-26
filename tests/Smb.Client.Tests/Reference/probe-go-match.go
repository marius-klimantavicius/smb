package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	smb2 "github.com/hirochachacha/go-smb2"
)

func main() {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	for _, normalize := range []bool{true, false} {
		smb2.NORMALIZE_PATH = normalize
		for _, line := range strings.Split(strings.TrimSuffix(string(input), "\n"), "\n") {
			fields := strings.Split(line, "\t")
			kind, pattern, name, label := fields[0], fields[1], fields[2], fields[3]
			if kind == "bytes" {
				pattern, name = fromHex(pattern), fromHex(name)
			}
			matched, err := smb2.Match(pattern, name)
			message := "-"
			if err != nil {
				if err != smb2.ErrBadPattern {
					log.Fatalf("%s returned an unexpected error: %v", label, err)
				}
				message = err.Error()
			}
			fmt.Printf("%t\t%s\t%t\t%t\t%s\n", normalize, label, matched, err == smb2.ErrBadPattern, message)
		}
	}
}

func fromHex(text string) string {
	decoded, err := hex.DecodeString(text)
	if err != nil {
		log.Fatal(err)
	}
	return string(decoded)
}
