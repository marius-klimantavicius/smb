// Run in the messages package of the pinned gokrb5 v8.4.4 checkout.
package messages

import (
	"fmt"
	"math"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestConfigurationRequestLifetimes(t *testing.T) {
	for _, c := range []struct {
		offset, lifetime time.Duration
	}{
		{0, -101}, {0, -100}, {0, -99}, {0, -1}, {0, 0},
		{0, 1}, {0, 99}, {0, 100}, {0, time.Second - 1}, {0, time.Second},
		{100, -101}, {100, -100}, {100, -99},
		{time.Second - 100, 99}, {time.Second - 100, 100}, {time.Second - 100, 101},
		{854775800, math.MinInt64}, {145224200, math.MaxInt64},
	} {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(c.offset)
			if time.Now().UnixNano() != 946684800000000000+int64(c.offset) {
				t.Fatalf("unexpected clock: %v", time.Now())
			}

			const realm = "AUDIT.TEST"
			cfg := config.New()
			cfg.LibDefaults.TicketLifetime = c.lifetime
			cfg.LibDefaults.RenewLifetime = c.lifetime
			client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
			service := types.NewPrincipalName(nametype.KRB_NT_SRV_HST, "HTTP/host.audit.test")

			as, err := NewASReqForTGT(realm, cfg, client)
			if err != nil {
				t.Fatal(err)
			}
			asDER, err := as.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			var decodedAS ASReq
			if err := decodedAS.Unmarshal(asDER); err != nil {
				t.Fatal(err)
			}

			// NewTGSReq uses this factory before attaching PA-TGS-REQ.
			tgs, err := tgsReq(client, service, realm, false, cfg)
			if err != nil {
				t.Fatal(err)
			}
			tgsDER, err := tgs.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			var decodedTGS TGSReq
			if err := decodedTGS.Unmarshal(tgsDER); err != nil {
				t.Fatal(err)
			}

			fmt.Printf("lifetime %d\t%d\t%d\t%s\t%d\t%s\n", c.offset, c.lifetime,
				decodedAS.ReqBody.Till.Unix(), formatRenewalTime(decodedAS.ReqBody.RTime),
				decodedTGS.ReqBody.Till.Unix(), formatRenewalTime(decodedTGS.ReqBody.RTime))
		})
	}
}

func formatRenewalTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return strconv.FormatInt(value.Unix(), 10)
}
