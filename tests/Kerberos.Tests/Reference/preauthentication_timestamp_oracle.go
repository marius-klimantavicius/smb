// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// go -C /path/to/gokrb5/v8 run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/preauthentication_timestamp_oracle.go
package main

import (
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	emit("nonzero", types.PAEncTSEnc{PATimestamp: stamp, PAUSec: 123456}, stamp, 123456)
	emit("missing", types.PAEncTSEnc{PATimestamp: stamp, PAUSec: 0}, stamp, 0)
	// Making the integer mandatory allows the Go ASN.1 encoder to emit an explicit zero.
	emit("explicit-zero", struct {
		PATimestamp time.Time `asn1:"generalized,explicit,tag:0"`
		PAUSec      int       `asn1:"explicit,tag:1"`
	}{stamp, 0}, stamp, 0)

	for _, sample := range []struct {
		name    string
		instant time.Time
	}{
		{"fractional-offset", stamp.Add(123456700).In(time.FixedZone("fixture", 150*60))},
		{"submicrosecond", stamp.Add(900)},
		{"before-unix-epoch", time.Unix(-1, 123456700)},
	} {
		// Apply GetPAEncTSEncAsnMarshalled's construction to a fixed clock instant.
		t := sample.instant.UTC()
		micros := int(t.UnixNano()/int64(time.Microsecond) - t.Unix()*1e6)
		emit(sample.name, types.PAEncTSEnc{PATimestamp: t, PAUSec: micros}, t.Truncate(time.Second), micros)
	}

	current, err := types.GetPAEncTSEncAsnMarshalled()
	check(err)
	var decoded types.PAEncTSEnc
	check(decoded.Unmarshal(current))
	if decoded.PATimestamp.Location() != time.UTC || decoded.PATimestamp.Nanosecond() != 0 ||
		decoded.PAUSec < 0 || decoded.PAUSec >= 1e6 {
		panic("unexpected current plaintext timestamp")
	}
}

func emit(name string, input interface{}, stamp time.Time, micros int) {
	wire, err := asn1.Marshal(input)
	check(err)
	var decoded types.PAEncTSEnc
	check(decoded.Unmarshal(wire))
	if !decoded.PATimestamp.Equal(stamp) || decoded.PAUSec != micros {
		panic("unexpected fields after unmarshaling " + name)
	}
	fmt.Printf("%s\t%X\n", name, wire)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
