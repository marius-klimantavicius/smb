// Command credential_metadata_oracle checks ordinary registered application metadata.
package main

import (
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

type Rating int16

type Badge string

func (b Badge) GobEncode() ([]byte, error) {
	return []byte("v1:" + string(b)), nil
}

func (b *Badge) GobDecode(data []byte) error {
	name, ok := strings.CutPrefix(string(data), "v1:")
	if !ok {
		return fmt.Errorf("invalid badge metadata")
	}
	*b = Badge(name)
	return nil
}

type Venue struct {
	Name     string
	Capacity uint32
}

type Event struct {
	Title     string
	Venue     Venue
	Slots     [2]int16
	Confirmed map[int16]string
	Notes     []any
}

func main() {
	gob.RegisterName("fixture/v1.Rating", Rating(0))
	gob.RegisterName("fixture/v1.Event", Event{})
	gob.RegisterName("fixture/v1.Badge", Badge(""))
	gob.Register([]any{})
	gob.Register(map[int16]string{})
	gob.Register(time.Time{})

	event := Event{
		Title:     "Workshop",
		Venue:     Venue{Name: "Room B", Capacity: 24},
		Slots:     [2]int16{0, 3},
		Confirmed: map[int16]string{4: "A", -1: "B"},
		Notes: []any{
			Rating(-7), uint8(255), float32(1.25), []int16{-2, 3}, []byte{1, 2}, nil,
			map[string]any{"week": int8(3)},
			time.Date(2026, 6, 17, 10, 0, 0, 123456789, time.UTC),
		},
	}
	expected := map[string]any{
		"event":       event,
		"badge":       Badge("featured"),
		"rating":      Rating(-7),
		"signed":      int8(-128),
		"unsigned":    uint16(65535),
		"floating":    float32(1.25),
		"position":    complex64(complex(6, -2)),
		"unavailable": math.Inf(1),
		"seats":       map[int16]string{2: "East"},
		"items":       []any{nil, "name", uint64(42), []bool{true, false}},
	}
	switch len(os.Args) {
	case 1:
		c := credentials.New("fixture", "SMB.TEST")
		c.SetAttributes(expected)
		wire, err := c.Marshal()
		if err != nil {
			panic(err)
		}
		fmt.Printf("%x\n", wire)
	case 2:
		b, err := os.ReadFile(os.Args[1])
		if err != nil {
			panic(err)
		}
		wire, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			panic(err)
		}
		var c credentials.Credentials
		if err := c.Unmarshal(wire); err != nil {
			panic(err)
		}
		if c.UserName() != "fixture" || !reflect.DeepEqual(c.Attributes(), expected) {
			panic(fmt.Sprintf("unexpected metadata: %#v", c.Attributes()))
		}
		fmt.Println("verified registered credential metadata")
	default:
		panic("expected at most one path to a hex credential snapshot")
	}
}
