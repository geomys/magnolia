// Command magnolia-signer is the service in front of the HSM. It signs the
// checkpoints and subtrees of the logs, and never signs a split view, even if an
// attacker controls the CA. It also signs CRLs. See the [signer] package for how.
//
// It runs on its own machine. The HSM is only connected to that machine, and the
// CA can only reach the HSM through magnolia-signer.
//
// Create the database, then the keys, then serve:
//
//	magnolia-signer create -db signer.db
//	magnolia-signer create-key -name oid/1.3.6.1.4.1.66252.1 \
//		-origin oid/1.3.6.1.4.1.66252.1.0.1 -crl -out keys/ca.pem
//	magnolia-signer serve -db signer.db -keys keys -if card0 -addr 192.0.2.10/24 \
//		-cert cert.pem -key key.pem -client-cert client.pem
//
// Each key can only sign the log with the given origin, so an attacker who controls
// the CA can't use it to start another log. A key made with -any-origin can sign
// any log in the database. Only a key made with -crl can sign CRLs. The keys must
// only ever be used with one database. The key files stand in for the HSM.
//
// See deploy/RUNBOOK.md for how to set up the machine.
//
// # Network
//
// A bug in the kernel's TCP/IP stack could let an attacker who controls the CA
// take over the signer, so the kernel doesn't process IP or TCP from the CA.
// Instead, magnolia-signer reads Ethernet frames from a packet socket, and has its
// own TCP/IP stack, which is written in Go. It has no way to listen on kernel TCP,
// and it can only talk to machines on its own subnet.
//
// deploy/lockdown.sh drops the packets before the kernel's IP code. The link stays
// down until it succeeds, and magnolia-signer doesn't have the privileges to bring
// it up.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"

	"geomys.org/magnolia/internal/signer"
	"geomys.org/magnolia/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	flags := flag.NewFlagSet("magnolia-signer "+os.Args[1], flag.ExitOnError)
	var err error
	switch os.Args[1] {
	case "create":
		err = create(flags)
	case "create-key":
		err = createKey(flags)
	case "serve":
		err = serve(flags)
	default:
		usage()
	}
	if err != nil {
		slog.Error("fatal error", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: magnolia-signer create | create-key | serve [flags]")
	os.Exit(2)
}

func create(flags *flag.FlagSet) error {
	db := flags.String("db", "", "path of the database to create")
	flags.Parse(os.Args[2:])
	return signer.Create(*db)
}

func createKey(flags *flag.FlagSet) error {
	name := flags.String("name", "", "cosigner name")
	origin := flags.String("origin", "", "origin of the only log that the key can sign")
	anyOrigin := flags.Bool("any-origin", false, "let the key sign any log, instead of -origin")
	crl := flags.Bool("crl", false, "let the key also sign CRLs")
	out := flags.String("out", "", "path of the key file to create")
	flags.Parse(os.Args[2:])
	if (*origin != "") == *anyOrigin {
		return errors.New("one of -origin and -any-origin is required")
	}
	if *anyOrigin {
		*origin = signer.AnyOrigin
	}
	v, err := generateKey(*out, *name, *origin, *crl)
	if err != nil {
		return err
	}
	fmt.Println(v)
	return nil
}

func serve(flags *flag.FlagSet) error {
	db := flags.String("db", "", "path to the database")
	keysDir := flags.String("keys", "", "directory with the key files")
	ifname := flags.String("if", "", "network interface, which must be up, and have no kernel address")
	addr := flags.String("addr", "", "IPv4 address and prefix length of the subnet shared with the client")
	certFile := flags.String("cert", "", "TLS certificate of the signer")
	keyFile := flags.String("key", "", "TLS key of the signer")
	clientFile := flags.String("client-cert", "", "TLS certificate of the only allowed client")
	flags.Parse(os.Args[2:])

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	client, err := readCertificate(*clientFile)
	if err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(*addr)
	if err != nil {
		return err
	}

	keys, err := readKeys(*keysDir)
	if err != nil {
		return err
	}
	s, err := signer.Open(*db, keys)
	if err != nil {
		return err
	}

	f, mac, err := wire.OpenPacket(*ifname)
	if err != nil {
		return err
	}
	l, err := wire.Listen(f, mac, prefix, 443)
	if err != nil {
		return err
	}
	slog.Info("serving", "addr", prefix, "mac", mac.String())
	return s.Serve(l, slog.Default(), cert, client)
}

func readCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate in " + path)
	}
	return x509.ParseCertificate(block.Bytes)
}
