// Command serverd runs the service on netstack over a packet socket.
//
//go:build linux

package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/netip"

	"userspace-tcp/server"
	"userspace-tcp/wire"
)

func main() {
	ifname := flag.String("if", "eth0", "")
	addr := flag.String("addr", "10.0.2.15/24", "")
	gw := flag.String("gw", "10.0.2.2", "")
	certFile := flag.String("cert", "", "PEM certificate; empty means a throwaway one")
	keyFile := flag.String("key", "", "")
	flag.Parse()

	cert, err := server.SelfSigned()
	if *certFile != "" {
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
	}
	if err != nil {
		log.Fatal(err)
	}
	f, mac, err := wire.OpenPacket(*ifname)
	if err != nil {
		log.Fatal(err)
	}
	s, err := wire.New(f, mac, netip.MustParsePrefix(*addr), netip.MustParseAddr(*gw),
		func(err error) { log.Fatal(err) })
	if err != nil {
		log.Fatal(err)
	}
	l, err := s.Listen(443)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("serving on %s (%s)", *addr, mac)
	log.Fatal(server.Serve(l, cert))
}
