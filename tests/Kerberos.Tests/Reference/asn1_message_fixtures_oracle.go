// Run from the pinned gokrb5 v8 module with the managed Reference directory as the sole argument.
// Redirect stdout to asn1-message-fixtures.txt.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
)

type decoder interface {
	Unmarshal([]byte) error
}

type marshaler interface {
	Marshal() ([]byte, error)
}

func main() {
	ref := os.Args[1]
	fmt.Println("# MIT ASN.1 vectors from gokrb5 47cd2e7744531465a983bf457bac38e6ad8f4684")
	fmt.Println("# Tab-separated name, input DER, and Go output DER when it differs. A dash reuses an existing .hex file.")
	fmt.Println("# Status rows contain the decoded protocol error code and text from Go.")
	for _, fixture := range []struct {
		name, input string
		message     decoder
		asnTag      int // Used for structures without a Marshal method.
		existing    bool
	}{
		{"ticket", testdata.MarshaledKRB5ticket, new(messages.Ticket), 0, true},
		{"ap-req", testdata.MarshaledKRB5ap_req, new(messages.APReq), 0, true},
		{"ap-rep", testdata.MarshaledKRB5ap_rep, new(messages.APRep), asnAppTag.APREP, true},
		{"ap-reply-part", testdata.MarshaledKRB5ap_rep_enc_part, new(messages.EncAPRepPart), asnAppTag.EncAPRepPart, true},
		{"ap-reply-part-omitted", testdata.MarshaledKRB5ap_rep_enc_partOptionalsNULL, new(messages.EncAPRepPart), asnAppTag.EncAPRepPart, false},
		{"kdc-request-body", testdata.MarshaledKRB5kdc_req_body, new(messages.KDCReqBody), 0, false},
		{"kdc-request-body-additional-tickets", testdata.MarshaledKRB5kdc_req_bodyOptionalsNULLexceptsecond_ticket, new(messages.KDCReqBody), 0, false},
		{"kdc-request-body-service", testdata.MarshaledKRB5kdc_req_bodyOptionalsNULLexceptserver, new(messages.KDCReqBody), 0, false},
		{"as-request", testdata.MarshaledKRB5as_req, new(messages.ASReq), 0, true},
		{"as-request-additional-tickets", testdata.MarshaledKRB5as_reqOptionalsNULLexceptsecond_ticket, new(messages.ASReq), 0, false},
		{"as-request-service", testdata.MarshaledKRB5as_reqOptionalsNULLexceptserver, new(messages.ASReq), 0, false},
		{"tgs-request", testdata.MarshaledKRB5tgs_req, new(messages.TGSReq), 0, true},
		{"tgs-request-additional-tickets", testdata.MarshaledKRB5tgs_reqOptionalsNULLexceptsecond_ticket, new(messages.TGSReq), 0, false},
		{"tgs-request-service", testdata.MarshaledKRB5tgs_reqOptionalsNULLexceptserver, new(messages.TGSReq), 0, false},
		{"as-reply", testdata.MarshaledKRB5as_rep, new(messages.ASRep), 0, true},
		{"as-reply-omitted", testdata.MarshaledKRB5as_repOptionalsNULL, new(messages.ASRep), 0, false},
		{"tgs-reply", testdata.MarshaledKRB5tgs_rep, new(messages.TGSRep), 0, true},
		{"tgs-reply-omitted", testdata.MarshaledKRB5tgs_repOptionalsNULL, new(messages.TGSRep), 0, false},
		{"encrypted-reply-part", testdata.MarshaledKRB5enc_kdc_rep_part, new(messages.EncKDCRepPart), 0, true},
		{"encrypted-reply-part-omitted", testdata.MarshaledKRB5enc_kdc_rep_partOptionalsNULL, new(messages.EncKDCRepPart), 0, false},
		{"krb-error", testdata.MarshaledKRB5error, new(messages.KRBError), 0, true},
		{"krb-error-omitted", testdata.MarshaledKRB5errorOptionalsNULL, new(messages.KRBError), 0, false},
		{"krb-priv", testdata.MarshaledKRB5priv, new(messages.KRBPriv), 0, true},
		{"krb-priv-part", testdata.MarshaledKRB5enc_priv_part, new(messages.EncKrbPrivPart), asnAppTag.EncKrbPrivPart, true},
		{"krb-priv-part-omitted", testdata.MarshaledKRB5enc_priv_partOptionalsNULL, new(messages.EncKrbPrivPart), asnAppTag.EncKrbPrivPart, false},
		{"krb-safe", testdata.MarshaledKRB5safe, new(messages.KRBSafe), asnAppTag.KRBSafe, true},
		{"krb-safe-omitted", testdata.MarshaledKRB5safeOptionalsNULL, new(messages.KRBSafe), asnAppTag.KRBSafe, false},
	} {
		input, err := hex.DecodeString(fixture.input)
		check(fixture.name, err)
		check(fixture.name, fixture.message.Unmarshal(input))

		var output []byte
		if message, ok := fixture.message.(marshaler); ok {
			output, err = message.Marshal()
		} else {
			output, err = asn1.Marshal(reflect.ValueOf(fixture.message).Elem().Interface())
			check(fixture.name, err)
			output = asn1tools.AddASNAppTag(output, fixture.asnTag)
		}
		check(fixture.name, err)
		if fixture.existing {
			saved, err := os.ReadFile(filepath.Join(ref, fixture.name+".hex"))
			check(fixture.name, err)
			if !strings.EqualFold(strings.TrimSpace(string(saved)), fixture.input) {
				panic(fixture.name + ": existing DER differs from the pinned input")
			}
		}

		if bytes.Equal(input, output) {
			if !fixture.existing {
				fmt.Printf("%s\t%x\n", fixture.name, input)
			}
		} else {
			if fixture.existing {
				fmt.Printf("%s\t-\t%x\n", fixture.name, output)
			} else {
				fmt.Printf("%s\t%x\t%x\n", fixture.name, input, output)
			}
		}

		if message, ok := fixture.message.(*messages.KRBError); ok {
			for _, reply := range []decoder{new(messages.ASRep), new(messages.TGSRep), new(messages.APRep), new(messages.KRBPriv), new(messages.KRBSafe)} {
				protocolError, ok := reply.Unmarshal(input).(messages.KRBError)
				if !ok || protocolError.ErrorCode != message.ErrorCode || protocolError.Error() != message.Error() {
					panic(fmt.Sprintf("%s: %T did not return the decoded protocol error", fixture.name, reply))
				}
			}
			fmt.Printf("%s-status\t%d\t%s\n", fixture.name, message.ErrorCode, message.Error())
		}
	}
}

func check(name string, err error) {
	if err != nil {
		panic(fmt.Sprintf("%s: %v", name, err))
	}
}
