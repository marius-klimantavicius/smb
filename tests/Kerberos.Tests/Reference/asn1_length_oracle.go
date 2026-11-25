// Run from the pinned gokrb5/v8 module with a 64-bit Go toolchain.
package main

import (
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/jcmturner/gokrb5/v8/asn1tools"
)

func main() {
	if strconv.IntSize != 64 {
		panic("the ASN.1 length oracle requires a 64-bit Go int")
	}
	for _, length := range []int64{
		math.MinInt64, -257, -256, -1, 0, 127, 128, 255, 256,
		math.MaxInt32, 1 << 31, 1 << 32, 1 << 48, 1<<56 - 1, 1 << 56, math.MaxInt64,
	} {
		result := observe(func() string {
			return hex.EncodeToString(asn1tools.MarshalLengthBytes(int(length)))
		})
		fmt.Printf("marshal %d %s\n", length, result)
	}

	for _, input := range []string{
		"-", "30", "3000", "3003020101", "307f", "308180", "308201", "3082007f",
		"3080", "308480000000", "30850100000000", "30880100000000000000",
		"30887fffffffffffffff", "30888000000000000000", "3088ffffffffffffffff",
		"308901000000000000002a",
		hex.EncodeToString(asn1tools.AddASNAppTag([]byte{2, 1, 1}, 31)),
	} {
		encoded, err := hex.DecodeString(strings.TrimPrefix(input, "-"))
		if err != nil {
			panic(err)
		}
		// Restrict the slice to the supplied bytes, matching the extent of a .NET span.
		encoded = encoded[:len(encoded):len(encoded)]
		result := observe(func() string { return strconv.Itoa(asn1tools.GetLengthFromASN(encoded)) })
		fmt.Printf("read %s %s\n", input, result)
	}
}

func observe(call func() string) (result string) {
	defer func() {
		if failure := recover(); failure != nil {
			message := fmt.Sprint(failure)
			switch {
			case strings.Contains(message, "integer divide by zero"):
				result = "divide-by-zero"
			case strings.Contains(message, "out of range"):
				result = "truncated"
			default:
				panic(failure)
			}
		}
	}()
	return call()
}
