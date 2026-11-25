// Command configuration_errors_oracle records diagnostics from the pinned gokrb5 public parsers.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jcmturner/gokrb5/v8/config"
)

func main() {
	const defaults = "[libdefaults]\n"
	const realms = "[realms]\n"
	const realm = realms + "TEST = {\n"
	const domain = "[domain_realm]\n"
	cases := []struct{ name, input string }{
		{"libdefaults-line", defaults + "\t\u00a0défaut 🧪\t # comment\r\n"},
		{"boolean", defaults + "  FORWARDABLE\t= TrUe  ; comment\n"},
		{"boolean-extra-equals", defaults + "rdns = off = true\n"},
		{"ccache-range", defaults + "ccache_type = 5\n"},
		{"ccache-sign", defaults + "ccache_type = +4\n"},
		{"timesync", defaults + "kdc_timesync = -1\n"},
		{"realm-try-domains", defaults + "realm_try_domains = -2\n"},
		{"checksum", defaults + "safe_checksum_type = 2147483648\n"},
		{"udp-limit", defaults + "udp_preference_limit = 32701\n"},
		{"preauth-space", defaults + "preferred_preauth_types = 17, 16\n"},
		{"preauth-range", defaults + "preferred_preauth_types = +2147483648\n"},
		{"preauth-range-before-syntax", defaults + "preferred_preauth_types = 4294967296x\n"},
		{"preauth-syntax-before-range", defaults + "preferred_preauth_types = -2147483649x\n"},
		{"preauth-unicode", defaults + "preferred_preauth_types = 17, É🧪\\\"\t\u2028\uE000\v\u0085x\n"},
		{"preauth-nul", defaults + "preferred_preauth_types = 17\x00\n"},
		{"hex-length", defaults + "kdc_default_options = 0xabc\n"},
		{"hex-byte-before-length", defaults + "kdc_default_options = 0x12g\n"},
		{"hex-utf8", defaults + "kdc_default_options = 0x12é\n"},
		{"hex-control", defaults + "kdc_default_options = 12\t34\n"},
		{"duration-unit", defaults + "clockskew = -3年\n"},
		{"duration-unicode-key", defaults + "TİCKET_LİFETİME = -3年\n"},
		{"timesync-unicode-key", defaults + "KDC_TIMESYNC = -1\n"},
		{"duration-day-unit", defaults + "renew_lifetime = 1d 3年\n"},
		{"duration-day-overflow", defaults + "ticket_lifetime = 4294967296d\n"},
		{"duration-nanoseconds-overflow", defaults + "ticket_lifetime = 9223372036854775808ns\n"},
		{"duration-clock-range", defaults + "clockskew = 32768:0\n"},
		{"duration-clock-fields", defaults + "clockskew = 1:2:3:4\n"},
		{"duration-seconds-nul", defaults + "clockskew = 17\x00\n"},
		{"domain-line", domain + "\t.hôte.example\u00a0 ; comment\r\n"},
		{"realm-opener", realms + " RÉALM.TEST {\t# comment\n"},
		{"realm-unpaired-close", realms + " }\t# comment\n"},
		{"realm-body", realm + "  kdc introuvable 🧪 \t# comment\n}\n"},
		{"realm-nested-opener-precedence", realm + " invalid body\n malformed {\n}\n}\n"},
		{"realm-legacy-comment-brace", realm + " v4_instance_convert = {\n invalid body # }\n }\n}\n"},
		{"incomplete-realm-before-domain", realm + " ignored body\n" + domain + "invalid mapping\n"},
		{"legacy-warning-before-fatal", realm + " v4_realm = OLD.TEST\n}\n" + defaults + "noaddresses = broken\n"},
		{"adjacent-header-precedence", realms + "# comment\n" + defaults + "}\n" + domain + "invalid mapping\n"},
	}
	output := json.NewEncoder(os.Stdout)
	output.SetEscapeHTML(false)
	for _, test := range cases {
		cfg, stringErr := config.NewFromString(test.input)
		fromReader, readerErr := config.NewFromReader(strings.NewReader(test.input))
		if cfg != nil || fromReader != nil || stringErr == nil || readerErr == nil || stringErr.Error() != readerErr.Error() {
			panic(fmt.Sprintf("%s returned mismatched failures: %v, %v", test.name, stringErr, readerErr))
		}
		if err := output.Encode([3]string{test.name, test.input, stringErr.Error()}); err != nil {
			panic(err)
		}
	}
	if err := output.Encode([3]string{"factory", "", config.InvalidErrorf("%s: %.2f", "é", 1.25).Error()}); err != nil {
		panic(err)
	}
}
