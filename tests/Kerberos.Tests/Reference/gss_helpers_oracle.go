// Command gss_helpers_oracle records named OIDs and legacy context flags from pinned gokrb5.
package main

import (
	"fmt"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/gssapi"
)

func main() {
	for _, name := range []gssapi.OIDName{
		gssapi.OIDKRB5, gssapi.OIDMSLegacyKRB5, gssapi.OIDSPNEGO, gssapi.OIDGSSIAKerb,
		"", "krb5", "MSLEGACYKRB5", "GSSIAKERB", " KRB5", "SPNEGO ", "1.2.840.113554.1.2.2", "unknown",
	} {
		fmt.Printf("oid\t%q\t%q\n", name, name.OID().String())
	}

	var zero gssapi.ContextFlags
	emitFlags("zero", zero)
	flags, separate := gssapi.NewContextFlags(), gssapi.NewContextFlags()
	emitFlags("created", flags)
	copied := flags
	copied.Bytes[0] = 0x80
	copied.BitLength = 31
	emitFlags("copy", copied)
	emitFlags("original", flags)
	copied.Bytes = []byte{0xA0, 0x80}
	copied.BitLength = 9
	emitFlags("replaced", copied)
	emitFlags("separate", separate)

	fmt.Printf("masks\t%d,%d,%d,%d,%d,%d,%d\n", gssapi.ContextFlagDeleg, gssapi.ContextFlagMutual,
		gssapi.ContextFlagReplay, gssapi.ContextFlagSequence, gssapi.ContextFlagConf,
		gssapi.ContextFlagInteg, gssapi.ContextFlagAnon)
}

func emitFlags(label string, flags gssapi.ContextFlags) {
	data := fmt.Sprintf("%X", flags.Bytes)
	if flags.Bytes == nil {
		data = "nil"
	}
	encoded, err := asn1.Marshal(asn1.BitString(flags))
	if err != nil {
		panic(err)
	}
	fmt.Printf("flags\t%s\t%d\t%s\t%X\n", label, flags.BitLength, data, encoded)
}
