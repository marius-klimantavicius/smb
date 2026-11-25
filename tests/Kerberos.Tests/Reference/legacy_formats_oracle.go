// Command legacy_formats_oracle emits tiny FILE cache and keytab format fixtures.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

func main() {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		panic("this oracle emits little-endian native FILE cache fields")
	}
	for version := byte(1); version <= 3; version++ {
		cache := writeCache(version)
		var parsed credentials.CCache
		if err := parsed.Unmarshal(cache); err != nil {
			panic(err)
		}
		if parsed.DefaultPrincipal.Realm != "SMB.TEST" || len(parsed.Credentials) != 1 ||
			parsed.Credentials[0].Server.PrincipalName.PrincipalNameString() != "cifs/fixture.example" {
			panic("incorrect FILE cache reference fixture")
		}
		fmt.Printf("ccache-v%d %x\n", version, cache)
	}

	var record bytes.Buffer
	write(&record, binary.LittleEndian, int16(3))
	for _, name := range []string{"SMB.TEST", "cifs", "fixture.example"} {
		write(&record, binary.LittleEndian, uint16(len(name)))
		record.WriteString(name)
	}
	write(&record, binary.LittleEndian, int32(1_600_000_000))
	record.WriteByte(1)
	write(&record, binary.LittleEndian, int16(17))
	write(&record, binary.LittleEndian, int16(16))
	record.Write(bytes.Repeat([]byte{0xa5}, 16))
	write(&record, binary.LittleEndian, uint32(257))

	tab := bytes.NewBuffer([]byte{5, 1})
	write(tab, binary.LittleEndian, int32(-3))
	tab.Write([]byte{0, 0, 0})
	write(tab, binary.LittleEndian, int32(record.Len()))
	tab.Write(record.Bytes())
	keys := keytab.New()
	if err := keys.Unmarshal(tab.Bytes()); err != nil {
		panic(err)
	}
	if len(keys.Entries) != 1 || keys.Entries[0].KVNO != 257 {
		panic("incorrect keytab reference fixture")
	}
	fmt.Printf("keytab-v1 %x\n", tab.Bytes())
	encoded, err := keys.Marshal()
	if err != nil || binary.LittleEndian.Uint16(encoded[6:8]) != 2 {
		panic("unexpected gokrb5 version 1 keytab re-encoding")
	}
	if err := keytab.New().Unmarshal(encoded); err == nil {
		panic("gokrb5 unexpectedly accepted its own version 1 keytab re-encoding")
	}
	fmt.Printf("keytab-v1-go-reencoded %x\n", encoded)
}

func writeCache(version byte) []byte {
	var order binary.ByteOrder = binary.BigEndian
	if version < 3 {
		order = binary.LittleEndian
	}
	buffer := bytes.NewBuffer([]byte{5, version})
	principal(buffer, order, version, "user")
	principal(buffer, order, version, "user")
	principal(buffer, order, version, "cifs", "fixture.example")
	if version == 3 {
		write(buffer, order, int16(23))
	}
	write(buffer, order, int16(17))
	data(buffer, order, bytes.Repeat([]byte{0xa5}, 16))
	for _, stamp := range []int32{1_600_000_000, 1_600_000_001, 1_600_003_600, 0} {
		write(buffer, order, stamp)
	}
	buffer.WriteByte(0)
	buffer.Write([]byte{0x40, 0, 0, 0})
	write(buffer, order, int32(0))
	write(buffer, order, int32(0))
	data(buffer, order, nil)
	data(buffer, order, nil)
	return buffer.Bytes()
}

func principal(buffer *bytes.Buffer, order binary.ByteOrder, version byte, names ...string) {
	count := int32(len(names))
	if version == 1 {
		count++
	} else {
		write(buffer, order, int32(1))
	}
	write(buffer, order, count)
	data(buffer, order, []byte("SMB.TEST"))
	for _, name := range names {
		data(buffer, order, []byte(name))
	}
}

func data(buffer *bytes.Buffer, order binary.ByteOrder, values []byte) {
	write(buffer, order, int32(len(values)))
	buffer.Write(values)
}

func write(buffer *bytes.Buffer, order binary.ByteOrder, value interface{}) {
	if err := binary.Write(buffer, order, value); err != nil {
		panic(err)
	}
}
