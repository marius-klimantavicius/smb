package main

import (
	"fmt"

	"github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
)

func main() {
	const changed = "changed %s"
	internal := &smb2.InternalError{}
	fmt.Printf("internal initial\t%s\n", internal.Error())
	internal.Message = changed
	fmt.Printf("internal changed\t%s\n", internal.Error())
	internal.Message = ""
	fmt.Printf("internal reset\t%s\n", internal.Error())

	invalid := &smb2.InvalidResponseError{}
	fmt.Printf("invalid response initial\t%s\n", invalid.Error())
	invalid.Message = changed
	fmt.Printf("invalid response changed\t%s\n", invalid.Error())
	invalid.Message = ""
	fmt.Printf("invalid response reset\t%s\n", invalid.Error())

	response := &smb2.ResponseError{}
	printResponse := func(stage string) {
		fmt.Printf("response %s %08x\t%s\n", stage, response.Code, response.Error())
	}
	printResponse("initial")
	response.Code = uint32(erref.STATUS_ACCESS_DENIED)
	printResponse("known")
	response.Code = 0xdeadbeef
	printResponse("unknown")
	response.Code = uint32(erref.STATUS_WAIT_0)
	printResponse("reset")
}
