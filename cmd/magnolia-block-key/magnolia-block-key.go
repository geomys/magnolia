// Command magnolia-block-key records that the private key of a public key was
// reported as compromised, so that a magnolia-ca instance doesn't accept the
// public key in CSRs or as an account key.
//
//	magnolia-block-key -c magnolia-ca.yaml -comment "reported by ... on ..." key.pem
//
// The file has a single PEM block: a certificate, a certificate request, or a
// public key. The key is added to the accounts database of the config file
// (specified with -c, by default magnolia-ca.yaml), with the comment, which
// should say who reported the key and how the compromise was demonstrated.
//
// magnolia-ca doesn't need to be restarted.
package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"

	"geomys.org/magnolia/internal/ca"
	"geomys.org/magnolia/internal/caconfig"
)

func main() {
	flags := flag.NewFlagSet("magnolia-block-key", flag.ExitOnError)
	configFlag := flags.String("c", "magnolia-ca.yaml", "path to the config file")
	commentFlag := flags.String("comment", "", "who reported the key, and how")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: magnolia-block-key [-c config] -comment text key.pem")
		flags.PrintDefaults()
	}
	flags.Parse(os.Args[1:])
	if flags.NArg() != 1 || *commentFlag == "" {
		flags.Usage()
		os.Exit(2)
	}

	c, err := caconfig.Load(*configFlag)
	if err != nil {
		fatal(fmt.Errorf("failed to load config file: %w", err))
	}
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		fatal(err)
	}
	pk, err := publicKey(data)
	if err != nil {
		fatal(fmt.Errorf("%s: %w", flags.Arg(0), err))
	}
	added, err := ca.AddCompromisedKey(c.Accounts, pk, *commentFlag)
	if err != nil {
		fatal(err)
	}
	if added {
		fmt.Fprintln(os.Stderr, "the key was added to", c.Accounts)
	} else {
		fmt.Fprintln(os.Stderr, "the key was already in", c.Accounts)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// publicKey returns the public key of the certificate, certificate request,
// or public key in data, which is a single PEM block.
func publicKey(data []byte) (crypto.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than a PEM block")
	}
	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	case "CERTIFICATE REQUEST":
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return nil, err
		}
		return csr.PublicKey, nil
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}
