package main

import (
	"fmt"
	"github.com/beaglemoo/kova"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/corazawaf/coraza-caddy/v2"
	_ "github.com/hslatman/caddy-crowdsec-bouncer/http"
	"os"
)

var version = "dev"

func main() {
	kova.Version = version
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("Kova", version)
		return
	}
	if len(os.Args) > 1 && kova.Control(os.Args[1:]) {
		return
	}
	caddycmd.Main()
}
