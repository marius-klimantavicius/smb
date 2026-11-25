// Run from the pinned gokrb5 v8 module to generate kdc-preauthentication.txt.
package main

import (
	"fmt"
	"reflect"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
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
		verifyReplyData(cfg, req, tgsReq, rep, tgsRep, part)
		return part.Marshal()
	})
}

func verifyReplyData(cfg *config.Config, req messages.ASReq, tgsReq messages.TGSReq, as messages.ASRep, tgs messages.TGSRep, part messages.EncKDCRepPart) {
	creds := credentials.New(as.CName.PrincipalNameString(), as.CRealm)
	creds.WithPassword("synthetic-pa-data-fixture")
	part.AuthTime = time.Now().UTC()
	part.EndTime = part.AuthTime.Add(time.Hour)
	der, err := part.Marshal()
	check(err)
	key, _, err := crypto.GetKeyFromPassword(creds.Password(), as.CName, as.CRealm, part.Key.KeyType, nil)
	check(err)
	as.EncPart, err = crypto.GetEncryptedData(der, key, keyusage.AS_REP_ENCPART, 0)
	check(err)
	valid, err := as.Verify(cfg, creds, req)
	check(err)
	if !valid || !reflect.DeepEqual(as.DecryptedEncPart.EncPAData, part.EncPAData) {
		panic("verified AS reply did not preserve encrypted PA-DATA")
	}

	tgs.EncPart, err = crypto.GetEncryptedData(der, part.Key, keyusage.TGS_REP_ENCPART_SESSION_KEY, 0)
	check(err)
	check(tgs.DecryptEncPart(part.Key))
	valid, err = tgs.Verify(cfg, tgsReq)
	check(err)
	if !valid || !reflect.DeepEqual(tgs.DecryptedEncPart.EncPAData, part.EncPAData) {
		panic("verified TGS reply did not preserve encrypted PA-DATA")
	}
}

func emit(model string, marshal func(types.PADataSequence) ([]byte, error)) {
	for _, fixture := range []struct {
		name string
		data types.PADataSequence
	}{
		{"absent", nil},
		{"empty", types.PADataSequence{}},
		{"populated", types.PADataSequence{
			{PADataType: 16501, PADataValue: []byte{0x01, 0x80, 0xff}},
			{PADataType: 16500, PADataValue: []byte{}},
			{PADataType: 16501, PADataValue: []byte{0x00, 0x42}},
		}},
	} {
		der, err := marshal(fixture.data)
		check(err)
		fmt.Printf("%s %s %x\n", model, fixture.name, der)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
