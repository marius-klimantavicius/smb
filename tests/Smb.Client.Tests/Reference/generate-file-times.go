// Run from a disposable copy of go-smb2 v1.1.0 under cmd/file-time-vectors.
package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func main() {
	const epoch = 116444736000000000
	fmt.Println("# read\tname\tfour FILETIMEs (hex)\tcreation ns\taccess ns\twrite ns\tchange ns")
	read("mixed", 133486382451234567, epoch+math.MaxInt64/100+1, epoch+math.MinInt64/100-1, epoch-12345678)
	read("limits", 0, math.MaxUint64, epoch, 1<<63)

	fmt.Println("# write\tname\taccess ns\twrite ns\tFILE_BASIC_INFORMATION (hex)")
	write("normal", time.Unix(1704164645, 123456700), time.Unix(-2, 765432200))
	write("negative-sub-tick", time.Unix(0, -99), time.Unix(0, -199))
	write("positive-sub-tick", time.Unix(0, 99), time.Unix(0, 199))
	write("extrema", time.Unix(0, math.MinInt64), time.Unix(0, math.MaxInt64))
	write("date-time-offset", time.Time{}, time.Date(2500, 1, 2, 3, 4, 5, 123456700, time.FixedZone("UTC-7", -7*3600)))
}

func read(name string, filetimes ...uint64) {
	bytes := make([]byte, len(filetimes)*8)
	for i, value := range filetimes {
		binary.LittleEndian.PutUint64(bytes[i*8:], value)
	}
	fmt.Printf("read\t%s\t%x", name, bytes)
	for i := range filetimes {
		decoder := w.FiletimeDecoder(bytes[i*8:])
		fmt.Printf("\t%d", time.Unix(0, decoder.Nanoseconds()).UnixNano())
	}
	fmt.Println()
}

func write(name string, access, modification time.Time) {
	accessNanos, modificationNanos := access.UnixNano(), modification.UnixNano()
	info := &w.FileBasicInformationEncoder{
		LastAccessTime: w.NsecToFiletime(accessNanos),
		LastWriteTime:  w.NsecToFiletime(modificationNanos),
	}
	bytes := make([]byte, info.Size())
	info.Encode(bytes)
	fmt.Printf("write\t%s\t%d\t%d\t%x\n", name, accessNanos, modificationNanos, bytes)
}
