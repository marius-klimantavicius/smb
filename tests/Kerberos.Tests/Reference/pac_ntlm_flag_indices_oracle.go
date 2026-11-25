// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"

	"github.com/jcmturner/gokrb5/v8/pac"
)

func main() {
	fmt.Printf("NTLMSupCredLMOWF %d\n", pac.NTLMSupCredLMOWF)
	fmt.Printf("NTLMSupCredNTOWF %d\n", pac.NTLMSupCredNTOWF)
}
