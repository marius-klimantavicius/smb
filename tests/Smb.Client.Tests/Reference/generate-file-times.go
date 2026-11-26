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
	read("read", "mixed", nil, 133486382451234567, epoch+math.MaxInt64/100+1, epoch+math.MinInt64/100-1, epoch-12345678)
	read("read", "limits", nil, 0, math.MaxUint64, epoch, 1<<63)

	fmt.Println("# read-local\tzone\tfour FILETIMEs (hex)\tfour Unix nanoseconds\tfour offset seconds")
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		panic(err)
	}
	// The extra FILETIME ticks wrap to -4 ns in the signed Unix nanoseconds.
	const justBefore = ((19 << 64) - 4) / 100
	spring := uint64(epoch + time.Date(1969, 4, 27, 7, 0, 0, 0, time.UTC).UnixNano()/100)
	fall := uint64(epoch + time.Date(2024, 11, 3, 6, 0, 0, 0, time.UTC).UnixNano()/100)
	read("read-local", ny.String(), ny, spring+justBefore, spring, fall+justBefore, fall)

	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		panic(err)
	}
	read("read-local", kolkata.String(), kolkata, epoch+justBefore, epoch, 133486382451234567, epoch+justBefore+1)
	historical := uint64(epoch + time.Date(1905, 1, 2, 3, 4, 5, 123456700, time.UTC).UnixNano()/100)
	kolkataTransition := uint64(epoch + time.Date(1905, 12, 31, 18, 38, 50, 0, time.UTC).UnixNano()/100)
	read("read-exact-local", kolkata.String(), kolkata, historical, kolkataTransition+justBefore, kolkataTransition, kolkataTransition+1)

	manila, err := time.LoadLocation("Asia/Manila")
	if err != nil {
		panic(err)
	}
	manilaTransition := uint64(epoch + time.Date(1844, 12, 31, 15, 56, 8, 0, time.UTC).UnixNano()/100)
	read("read-exact-local", manila.String(), manila, epoch+math.MaxInt64/100+1, manilaTransition+justBefore, manilaTransition, epoch+math.MinInt64/100-1)

	fmt.Println("# write\tname\taccess ns\twrite ns\tFILE_BASIC_INFORMATION (hex)")
	write("normal", time.Unix(1704164645, 123456700), time.Unix(-2, 765432200))
	write("negative-sub-tick", time.Unix(0, -99), time.Unix(0, -199))
	write("positive-sub-tick", time.Unix(0, 99), time.Unix(0, 199))
	write("extrema", time.Unix(0, math.MinInt64), time.Unix(0, math.MaxInt64))
	write("date-time-offset", time.Time{}, time.Date(2500, 1, 2, 3, 4, 5, 123456700, time.FixedZone("UTC-7", -7*3600)))
	write("zero-time", time.Time{}, time.Time{})
	write("zero-access", time.Time{}, time.Unix(0, -100))
	write("zero-modification", time.Unix(0, 100), time.Time{})
	write("unix-epoch", time.Unix(0, 0), time.Unix(0, 0))
	write("exact-tick", time.Unix(0, -100), time.Unix(0, 100))
	write("past-tick", time.Unix(0, -101), time.Unix(0, 101))
}

func read(kind, name string, zone *time.Location, filetimes ...uint64) {
	bytes := make([]byte, len(filetimes)*8)
	for i, value := range filetimes {
		binary.LittleEndian.PutUint64(bytes[i*8:], value)
	}
	fmt.Printf("%s\t%s\t%x", kind, name, bytes)
	var times []time.Time
	for i := range filetimes {
		decoder := w.FiletimeDecoder(bytes[i*8:])
		timestamp := time.Unix(0, decoder.Nanoseconds())
		times = append(times, timestamp)
		fmt.Printf("\t%d", timestamp.UnixNano())
	}
	if zone != nil {
		for _, timestamp := range times {
			_, offset := timestamp.In(zone).Zone()
			fmt.Printf("\t%d", offset)
		}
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
