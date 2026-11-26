// Read JSON lines of [normalization mode, root, pattern] and emit matches or an error.
package main

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"os"
	"time"

	smb "github.com/hirochachacha/go-smb2"
)

func main() {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+os.Args[1], 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	dialer := smb.Dialer{Initiator: &smb.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"}}
	session, err := dialer.Dial(conn)
	if err != nil {
		log.Fatal(err)
	}
	defer session.Logoff()
	share, err := session.Mount("share")
	if err != nil {
		log.Fatal(err)
	}
	defer share.Umount()

	preserveShape := len(os.Args) > 2 && os.Args[2] == "--preserve-shape"
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		var query [3]string
		if err := json.Unmarshal(input.Bytes(), &query); err != nil {
			log.Fatal(err)
		}
		smb.NORMALIZE_PATH = query[0] == "1"
		var matches []string
		if query[1] == "SHARE" {
			matches, err = share.Glob(query[2])
		} else {
			matches, err = fs.Glob(share.DirFS(query[1]), query[2])
		}

		var result interface{} = matches
		if err != nil {
			result = err.Error()
		} else if matches == nil && !preserveShape {
			result = []string{}
		}
		if err := output.Encode(result); err != nil {
			log.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		log.Fatal(err)
	}
}
