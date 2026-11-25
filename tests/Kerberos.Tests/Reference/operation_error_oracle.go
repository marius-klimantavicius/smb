// Command operation_error_oracle records operation error chains from pinned gokrb5.
package main

import (
	"errors"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/krberror"
)

func emit(name string, err krberror.Krberror) {
	fmt.Printf("%s\t%s\n", name, err.Error())
}

func main() {
	original := krberror.New(krberror.EncodingError, "invalid value")
	emit("new", original)
	original.Add(krberror.KRBMsgError, "read failed")
	emit("original-after-add", original)

	wrapped := krberror.Errorf(original, krberror.ConfigError, "retry %02d (%s)", 7, "read")
	emit("wrap", wrapped)
	emit("original-after-wrap", original)
	wrappedAgain := krberror.Errorf(wrapped, krberror.KDCError, "request failed")
	emit("wrap-again", wrappedAgain)

	wrapped.Add(krberror.DecryptingError, "decrypt failed")
	emit("wrapped-after-add", wrapped)
	emit("wrapped-again-after-edit", wrappedAgain)
	original.Add(krberror.ChksumError, "checksum failed")
	emit("original-after-second-add", original)
	emit("wrapped-after-original-edit", wrapped)

	emit("create-literal", krberror.NewErrorf(krberror.EncryptingError, "value {0}"))
	emit("create-formatted", krberror.NewErrorf(krberror.EncryptingError, "value %.2f", 1.25))
	underlying := errors.New("timed out {retry}")
	emit("wrap-literal", krberror.Errorf(underlying, krberror.NetworkingError, "contact {0}"))
	external := krberror.Errorf(underlying, krberror.NetworkingError, "contact %s:%d", "kdc", 88)
	emit("wrap-external", external)
	externalAgain := krberror.Errorf(external, krberror.KDCError, "request failed")
	emit("wrap-external-again", externalAgain)
	externalAgain.Add(krberror.KRBMsgError, "read failed")
	emit("wrap-external-again-after-add", externalAgain)
	emit("external-after-edits", external)
}
