package main

import (
	"crypto/tls"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// page is the data of the home page.
type page struct {
	Exchange     string
	ExchangeHost string

	// Got is the certificate that the connection got.
	Got    string
	Reason string

	Version     string
	Group       string
	CipherSuite string
	Protocol    string
	UserAgent   string

	HelloSize    int
	HelloErr     string
	Sent         bool
	TrustAnchors []string
	ServerName   string
	Versions     string
	Groups       string
	Schemes      string
	Protocols    string
	CipherSuites string
	Extensions   string

	Classical certificateSummary
	// Certificates are the Merkle Tree Certificates of the server, in order
	// of preference.
	Certificates []certificateSummary
	// Pending is when the server tries to fetch a landmark-relative
	// certificate next, or empty if it has them all.
	Pending string
}

type certificateSummary struct {
	Issuer   string
	NotAfter string

	// Format is "landmark-relative" or "standalone", and Sent is true if the
	// connection got this certificate.
	Format        string
	Sent          bool
	Size          int
	URL           string
	Exchanged     string
	TrustAnchorID string
	Groups        []string
}

// isGREASE reports whether v is one of the values reserved by RFC 8701.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// names returns the names of the values of a ClientHello list, separated by
// spaces.
func names[T ~uint16](values []T, name func(T) string) string {
	var out []string
	for _, v := range values {
		if isGREASE(uint16(v)) {
			out = append(out, "GREASE")
		} else {
			out = append(out, name(v))
		}
	}
	return strings.Join(out, " ")
}

var extensionNames = map[uint16]string{
	0:                     "server_name",
	5:                     "status_request",
	10:                    "supported_groups",
	11:                    "ec_point_formats",
	13:                    "signature_algorithms",
	16:                    "application_layer_protocol_negotiation",
	18:                    "signed_certificate_timestamp",
	21:                    "padding",
	23:                    "extended_master_secret",
	27:                    "compress_certificate",
	28:                    "record_size_limit",
	34:                    "delegated_credential",
	35:                    "session_ticket",
	41:                    "pre_shared_key",
	42:                    "early_data",
	43:                    "supported_versions",
	44:                    "cookie",
	45:                    "psk_key_exchange_modes",
	47:                    "certificate_authorities",
	49:                    "post_handshake_auth",
	50:                    "signature_algorithms_cert",
	51:                    "key_share",
	57:                    "quic_transport_parameters",
	17613:                 "application_settings",
	extensionTrustAnchors: "trust_anchors",
	65037:                 "encrypted_client_hello",
	65281:                 "renegotiation_info",
}

func extensionName(v uint16) string {
	if name, ok := extensionNames[v]; ok {
		return name
	}
	return fmt.Sprintf("%d", v)
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func (d *demo) handleHome(w http.ResponseWriter, r *http.Request) {
	hc, ok := r.Context().Value(connInfoKey{}).(*helloConn)
	if !ok || hc.info == nil || r.TLS == nil {
		http.Error(w, "no record of the handshake of this connection", http.StatusInternalServerError)
		return
	}
	info := hc.info

	p := &page{
		Exchange: d.exchangeURL,
		Got:      "the classical certificate",
		Reason:   info.reason,

		Version:     tls.VersionName(r.TLS.Version),
		Group:       r.TLS.CurveID.String(),
		CipherSuite: tls.CipherSuiteName(r.TLS.CipherSuite),
		Protocol:    r.Proto,
		UserAgent:   r.UserAgent(),

		HelloSize:    info.helloSize,
		Sent:         info.sent,
		ServerName:   info.serverName,
		Versions:     names(info.versions, tls.VersionName),
		Groups:       names(info.curves, tls.CurveID.String),
		Schemes:      names(info.schemes, tls.SignatureScheme.String),
		Protocols:    strings.Join(info.protos, " "),
		CipherSuites: names(info.cipherSuites, tls.CipherSuiteName),
		Extensions:   names(info.extensions, extensionName),

		Classical: certificateSummary{
			Issuer:   info.credentials.classical.Leaf.Issuer.String(),
			NotAfter: formatTime(info.credentials.classical.Leaf.NotAfter),
		},
	}
	if u, err := url.Parse(d.exchangeURL); err == nil {
		p.ExchangeHost = u.Host
	}
	if info.helloErr != nil {
		p.HelloErr = info.helloErr.Error()
	}
	for _, id := range info.trustAnchors {
		p.TrustAnchors = append(p.TrustAnchors, idString(id))
	}
	if info.certificate != nil {
		p.Got = "the " + info.certificate.format() + " Merkle Tree Certificate"
	}
	now := time.Now()
	exchanged := make(map[*mtcCertificate]time.Time)
	for _, e := range info.credentials.exchanges {
		exchanged[e.standalone] = e.at
		if e.landmark != nil {
			exchanged[e.landmark] = e.at
		}
	}
	for _, m := range info.credentials.candidates(now) {
		summary := certificateSummary{
			Issuer:        m.certificate.Leaf.Issuer.String(),
			NotAfter:      formatTime(m.certificate.Leaf.NotAfter),
			Format:        m.format(),
			Sent:          m == info.certificate,
			Size:          len(m.certificate.Certificate[0]),
			URL:           m.url,
			Exchanged:     formatTime(exchanged[m]),
			TrustAnchorID: idString(m.id),
		}
		for _, pattern := range m.patterns {
			summary.Groups = append(summary.Groups, patternString(pattern))
		}
		p.Certificates = append(p.Certificates, summary)
	}
	if next, ok := info.credentials.nextLandmark(now); ok {
		p.Pending = formatTime(next)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := homeTemplate.Execute(w, p); err != nil {
		d.logger.Error("failed to render home page", "err", err)
	}
}

var homeTemplate = template.Must(template.New("home").Parse(`<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>magnolia-demo</title>
<style>
:root { color-scheme: light dark; }
body { font: 1rem/1.5 ui-monospace, monospace; max-width: 44rem; margin: 3rem auto; padding: 0 1rem; }
h1, h2 { font-size: 1rem; margin-top: 3rem; }
big { display: block; font-size: 2rem; font-weight: bold; line-height: 1.2; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; font-weight: normal; padding: 0; overflow-wrap: anywhere; }
th { width: 13rem; padding-right: 1rem; }
p { overflow-wrap: anywhere; }
</style>

<h1>magnolia-demo</h1>

<p>This is a (hacky!) demo for Merkle Tree Certificates.

<p>This server has two certificates for the same key: one from Let's Encrypt,
and a Merkle Tree Certificate it got in exchange for the first
at <a href="https://{{.ExchangeHost}}/">{{.ExchangeHost}}</a>. It sends the
Merkle Tree Certificate to clients that request it with the trust_anchors
extension.

<p>The Merkle Tree Certificate comes in two formats. Any client that trusts
the CA can verify the standalone certificate. The landmark-relative
certificate is much smaller, but only clients that have its landmark can
verify it, so the server only sends it to the clients that signal it.

<p>For an in-depth discussion of how to implement MTCs, see
<a href="https://github.com/tlswg/tls-trust-anchor-ids/blob/main/certificate-agility.md">Certificate Agility for HTTP Servers</a>.

<p>The Merkle Tree Certificate is for testing only. Its issuer is in the test
root store of the Chrome Quantum-resistant Root Program, which Chrome Canary
trusts only once it is enabled, following the
<a href="https://googlechrome.github.io/chromerootprogram/cqrp/testing/">testing instructions</a>.

<h2>This connection got</h2>

<big>{{.Got}}</big>

<p>Because {{.Reason}}.

<h2>ClientHello</h2>

<table>
<tr><th>trust_anchors<td>{{if not .Sent}}not sent{{else if not .TrustAnchors}}sent, empty{{else}}{{range .TrustAnchors}}{{.}} {{end}}{{end}}
<tr><th>server_name<td>{{.ServerName}}
<tr><th>supported_versions<td>{{.Versions}}
<tr><th>supported_groups<td>{{.Groups}}
<tr><th>signature_algorithms<td>{{.Schemes}}
<tr><th>ALPN protocols<td>{{.Protocols}}
<tr><th>cipher suites<td>{{.CipherSuites}}
<tr><th>extensions<td>{{.Extensions}}
<tr><th>size<td>{{.HelloSize}} bytes
{{if .HelloErr}}<tr><th>parsing error<td>{{.HelloErr}}
{{end}}</table>

<h2>Connection</h2>

<table>
<tr><th>version<td>{{.Version}}
<tr><th>key exchange<td>{{.Group}}
<tr><th>cipher suite<td>{{.CipherSuite}}
<tr><th>protocol<td>{{.Protocol}}
<tr><th>User-Agent<td>{{.UserAgent}}
</table>

<h2>Merkle Tree Certificates</h2>

<p>In order of preference.

{{range .Certificates}}<p>{{.Format}}{{if .Sent}}, sent on this connection{{end}}

<table>
<tr><th>trust anchor ID<td>{{.TrustAnchorID}}
<tr><th>trust anchor groups<td>{{range .Groups}}{{.}}<br>{{end}}
<tr><th>size<td>{{.Size}} bytes
<tr><th>issuer<td>{{.Issuer}}
<tr><th>expires<td>{{.NotAfter}}
<tr><th>exchanged<td>{{.Exchanged}}
<tr><th>URL<td><a href="{{.URL}}">{{.URL}}</a>
</table>

{{else}}<p>The server has no Merkle Tree Certificate, because the last exchange
failed.

{{end}}{{if .Pending}}<p>The landmark-relative certificate of the latest exchange is not available
yet. The server asks for it again at {{.Pending}}.

{{end}}
<h2>Classical certificate</h2>

<table>
<tr><th>issuer<td>{{.Classical.Issuer}}
<tr><th>expires<td>{{.Classical.NotAfter}}
</table>
`))
