// Command configuration_oracle emits configuration JSON from the pinned gokrb5 module.
package main

import (
	"fmt"
	"os"

	"github.com/jcmturner/gokrb5/v8/config"
)

func main() {
	c := config.New()
	if len(os.Args) == 1 {
		// These defaults are account-specific. Keep the checked-in output portable.
		c.LibDefaults.DefaultClientKeytabName = "/usr/local/var/krb5/user/{uid}/client.keytab"
		c.LibDefaults.K5LoginDirectory = "{home}"
	} else {
		var err error
		c, err = config.Load(os.Args[1])
		if _, warning := err.(config.UnsupportedDirective); err != nil && !warning {
			panic(err)
		}
	}
	output, err := c.JSON()
	if err != nil {
		panic(err)
	}
	fmt.Print(output)
}
