// Run from the pinned gokrb5 v8 module to generate kdc-preauthentication.txt.
package main

import (
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const realm = "PA.TEST"
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	client := types.NewPrincipalName(1, "alice")
	cfg := config.New()
	cfg.LibDefaults.DefaultTktEnctypeIDs = []int32{17}
	req, err := messages.NewASReqForChgPasswd(realm, cfg, client)
	if err != nil {
		panic(err)
	}
	req.ReqBody.Till, req.ReqBody.Nonce = stamp, 42
	if req.PAData == nil || len(req.PAData) != 0 {
		panic("expected the AS request factory to initialize empty PA-DATA")
	}
	emit("as-request", func(data types.PADataSequence) ([]byte, error) {
		req.PAData = data
		return req.Marshal()
	})

	tgsReq := messages.TGSReq{KDCReqFields: req.KDCReqFields}
	tgsReq.MsgType = msgtype.KRB_TGS_REQ
	tgsReq.ReqBody.KDCOptions = types.NewKrbFlags()
	emit("tgs-request", func(data types.PADataSequence) ([]byte, error) {
		tgsReq.PAData = data
		return tgsReq.Marshal()
	})

	encrypted := types.EncryptedData{EType: 17, KVNO: 1, Cipher: []byte{1, 2, 3}}
	ticket := messages.Ticket{TktVNO: 5, Realm: realm, SName: req.ReqBody.SName, EncPart: encrypted}
	rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{
		PVNO: 5, MsgType: msgtype.KRB_AS_REP, CRealm: realm, CName: client, Ticket: ticket, EncPart: encrypted,
	}}
	emit("as-reply", func(data types.PADataSequence) ([]byte, error) {
		rep.PAData = data
		return rep.Marshal()
	})

	tgsRep := messages.TGSRep{KDCRepFields: rep.KDCRepFields}
	tgsRep.MsgType = msgtype.KRB_TGS_REP
	emit("tgs-reply", func(data types.PADataSequence) ([]byte, error) {
		tgsRep.PAData = data
		return tgsRep.Marshal()
	})

	part := messages.EncKDCRepPart{
		Key:      types.EncryptionKey{KeyType: 17, KeyValue: []byte("0123456789abcdef")},
		LastReqs: []messages.LastReq{}, Nonce: 42, Flags: types.NewKrbFlags(),
		AuthTime: stamp, EndTime: stamp.Add(time.Hour), SRealm: realm, SName: ticket.SName,
	}
	emit("encrypted-reply-part", func(data types.PADataSequence) ([]byte, error) {
		part.EncPAData = data
		return part.Marshal()
	})
}

func emit(model string, marshal func(types.PADataSequence) ([]byte, error)) {
	for _, fixture := range []struct {
		name string
		data types.PADataSequence
	}{
		{"absent", nil},
		{"empty", types.PADataSequence{}},
		{"populated", types.PADataSequence{
			{PADataType: 16500, PADataValue: []byte{0x01, 0x80, 0xff}},
			{PADataType: 16501, PADataValue: []byte{}},
		}},
	} {
		der, err := marshal(fixture.data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s %s %x\n", model, fixture.name, der)
	}
}
