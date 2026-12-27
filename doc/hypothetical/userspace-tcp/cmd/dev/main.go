// Command dev runs the service on ordinary kernel TCP. It is a separate
// program so that the production binary has no way to listen on kernel TCP.
package main

import (
	"flag"
	"log"
	"net"

	"userspace-tcp/server"
)

func main() {
	addr := flag.String("addr", "localhost:8443", "")
	flag.Parse()
	cert, err := server.SelfSigned()
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("https://%s", l.Addr())
	log.Fatal(server.Serve(l, cert))
}
