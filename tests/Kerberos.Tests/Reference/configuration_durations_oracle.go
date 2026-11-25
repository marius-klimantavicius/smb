// Command configuration_durations_oracle checks exact duration assignments and parsing in gokrb5.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
)

func main() {
	durations := []time.Duration{0, 1, -1, 101, -101, math.MinInt64, math.MaxInt64}
	for i, skew := range durations {
		renew := durations[(i+1)%len(durations)]
		ticket := durations[(i+2)%len(durations)]

		assigned := config.New()
		assigned.LibDefaults.Clockskew = skew
		assigned.LibDefaults.RenewLifetime = renew
		assigned.LibDefaults.TicketLifetime = ticket
		want, err := assigned.JSON()
		if err != nil {
			panic(err)
		}

		parsed, err := config.NewFromString(fmt.Sprintf(
			"[libdefaults]\nclockskew = %dns\nrenew_lifetime = %dns\nticket_lifetime = %dns\n", skew, renew, ticket))
		if err != nil {
			panic(err)
		}
		if parsed.LibDefaults.Clockskew != skew || parsed.LibDefaults.RenewLifetime != renew || parsed.LibDefaults.TicketLifetime != ticket {
			panic("parsed durations differ from direct assignment")
		}
		got, err := parsed.JSON()
		if err != nil {
			panic(err)
		}
		if got != want {
			panic("parsed and assigned configurations differ in JSON")
		}
		var result struct {
			LibDefaults struct {
				Clockskew, RenewLifetime, TicketLifetime int64
			}
		}
		if err := json.Unmarshal([]byte(got), &result); err != nil {
			panic(err)
		}
		fields := result.LibDefaults
		fmt.Printf("%d\t%d\t%d\n", fields.Clockskew, fields.RenewLifetime, fields.TicketLifetime)
	}
}
