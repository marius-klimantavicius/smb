// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package ticketvalidity

import (
	"fmt"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestTicketValidity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const skew = 5 * time.Minute
		const tick = 100 * time.Nanosecond
		now := time.Now().UTC()
		cases := []struct {
			name             string
			start, end, skew time.Duration
			omitStart        bool
			flag             int
		}{
			{"valid", -time.Hour, time.Hour, skew, false, -1},
			{"expired", -2 * time.Hour, -time.Hour, skew, false, -1},
			{"future", time.Hour, 2 * time.Hour, skew, false, -1},
			{"invalid", -time.Hour, time.Hour, skew, false, flags.Invalid},
			{"invalid-and-expired", -2 * time.Hour, -time.Hour, skew, false, flags.Invalid},
			{"future-and-expired", time.Hour, -time.Hour, skew, false, -1},
			{"future-start-within-skew", skew - tick, time.Hour, skew, false, -1},
			{"start-at-skew", skew, time.Hour, skew, false, -1},
			{"start-after-skew", skew + tick, time.Hour, skew, false, -1},
			{"past-end-within-skew", -time.Hour, -skew + tick, skew, false, -1},
			{"end-at-skew", -time.Hour, -skew, skew, false, -1},
			{"end-before-skew", -time.Hour, -skew - tick, skew, false, -1},
			{"start-omitted", 0, time.Hour, 0, true, -1},
			{"start-omitted-and-expired", 0, -time.Hour, skew, true, -1},
			{"reversed-within-skew", skew, -skew, skew, false, -1},
			{"zero-skew", 0, 0, 0, false, -1},
			{"negative-skew", 0, time.Hour, -tick, false, -1},
			{"renewable-and-expired", -2 * time.Hour, -time.Hour, skew, false, flags.Renewable},
		}
		for _, c := range cases {
			part := messages.EncTicketPart{
				AuthTime: now.Add(time.Hour), EndTime: now.Add(c.end), RenewTill: now.Add(2 * time.Hour),
				Flags: types.NewKrbFlags(),
			}
			start := "-"
			if !c.omitStart {
				part.StartTime = now.Add(c.start)
				start = strconv.FormatInt(int64(c.start/tick), 10)
			}
			if c.flag >= 0 {
				types.SetFlag(&part.Flags, c.flag)
			}
			ticket := messages.Ticket{Realm: "FIXTURE.TEST", SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST,
				"HTTP/host.fixture.test"), DecryptedEncPart: part}
			ok, err := ticket.Valid(c.skew)
			code, text, message := int32(0), "-", "-"
			if !ok {
				krbErr, isKrbError := err.(messages.KRBError)
				if !isKrbError {
					t.Fatalf("%s: expected KRBError, got %v", c.name, err)
				}
				code, text, message = krbErr.ErrorCode, krbErr.EText, krbErr.Error()
			} else if err != nil {
				t.Fatalf("%s: unexpected error on success: %v", c.name, err)
			}
			fmt.Printf("validity %s\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n",
				c.name, start, c.end/tick, c.skew/tick, c.flag, code, text, message)
		}
	})
}
