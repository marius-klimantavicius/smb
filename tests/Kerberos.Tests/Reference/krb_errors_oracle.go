// Command krb_errors_oracle records KRB-ERROR wire and message fixtures from pinned gokrb5.
package main

import (
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	service := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/EXAMPLE.TEST")
	const realm = "EXAMPLE.TEST"
	const text = "拒否 – accès refusé 🔒"
	before := time.Now().UTC()
	errorMessage := messages.NewKRBError(service, realm, errorcode.KRB_ERR_GENERIC, text)
	after := time.Now().UTC()
	if errorMessage.PVNO != 5 || errorMessage.MsgType != msgtype.KRB_ERROR ||
		errorMessage.STime.Before(before) || errorMessage.STime.After(after) ||
		errorMessage.STime.Location() != time.UTC || errorMessage.Susec != errorMessage.STime.Nanosecond()/1000 ||
		errorMessage.ErrorCode != errorcode.KRB_ERR_GENERIC || errorMessage.Realm != realm ||
		errorMessage.SName.NameType != service.NameType || !errorMessage.SName.Equal(service) || errorMessage.EText != text {
		panic("unexpected NewKRBError result")
	}

	// Normalize the clock fields after checking the public constructor's live output.
	errorMessage.STime = time.Unix(1700000000, 123456700).UTC()
	errorMessage.Susec = 123456
	emit("text", errorMessage)

	minimal := errorMessage
	minimal.STime = time.Unix(1700000000, 0).UTC()
	minimal.Susec = 0
	minimal.EText = ""
	emit("omitted", minimal)

	empty := minimal
	empty.CTime = time.Time{}
	empty.Cusec = 0
	empty.CRealm = ""
	empty.CName = types.PrincipalName{}
	empty.EData = []byte{}
	emit("empty", empty)

	populated := errorMessage
	populated.ErrorCode = errorcode.KDC_ERR_PREAUTH_REQUIRED
	populated.CTime = time.Unix(1699999999, 654321000).UTC()
	populated.Cusec = 654321
	populated.CRealm = "例.TEST"
	populated.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "用户/α")
	populated.EData = []byte{0x30, 0x00}
	emit("populated", populated)

	epoch := minimal
	epoch.CTime = time.Unix(0, 0).UTC()
	epoch.Cusec = 0
	emit("client-epoch", epoch)
}

func emit(name string, message messages.KRBError) {
	encoded, err := message.Marshal()
	if err != nil {
		panic(err)
	}
	var decoded messages.KRBError
	if err := decoded.Unmarshal(encoded); err != nil {
		panic(err)
	}
	if decoded.EText != message.EText || decoded.Error() != message.Error() {
		panic("error text changed on round trip")
	}
	fmt.Printf("%s\t%x\t%s\n", name, encoded, message.Error())
}
