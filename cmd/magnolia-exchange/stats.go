package main

import (
	"html/template"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

type metrics struct {
	registry  *prometheus.Registry
	exchanges *prometheus.CounterVec   // by result
	duration  prometheus.Histogram     // of successful issuances
	requests  *prometheus.HistogramVec // by endpoint and status

	// The totals served at / are computed from the fields below, which
	// duplicate what exchanges counts.
	mu      sync.Mutex
	start   time.Time
	results map[string]int
}

func newMetrics() *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		exchanges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "exchanges_total",
			Help: "Number of exchange requests, by result: issued, reused, inProgress, malformed, " +
				"unverified, timeout, transport, protocol, or the ACME error type.",
		}, []string{"result"}),
		duration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "issuance_duration_seconds",
			Help:    "Time from sending the newOrder request to the finalize response, for successful issuances.",
			Buckets: []float64{.05, .1, .25, .5, .75, 1, 1.5, 2, 3, 5, 10, 20, 30, 60},
		}),
		requests: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "acme_request_duration_seconds",
			Help:    "Duration of requests to the CA, by endpoint and HTTP status, or error if there was no response.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
		}, []string{"endpoint", "status"}),
		start:   time.Now(),
		results: make(map[string]int),
	}
	m.registry.MustRegister(collectors.NewGoCollector())
	m.registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	registerer := prometheus.WrapRegistererWithPrefix("magnolia_exchange_", m.registry)
	registerer.MustRegister(m.exchanges, m.duration, m.requests)

	buildInfo, _ := debug.ReadBuildInfo()
	buildVersion := buildInfo.Main.Version
	buildCommit := ""
	for _, s := range buildInfo.Settings {
		if s.Key == "vcs.revision" {
			buildCommit = s.Value
			break
		}
	}
	buildInfoGauge := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "build_info",
			Help: "Build information about the running magnolia-exchange binary.",
		},
		[]string{"version", "commit"},
	)
	buildInfoGauge.WithLabelValues(buildVersion, buildCommit).Set(1)
	registerer.MustRegister(buildInfoGauge)
	return m
}

// record counts an exchange request, with its result.
func (m *metrics) record(result string) {
	m.exchanges.WithLabelValues(result).Inc()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.results[result]++
}

// summary is the data of the home page.
type summary struct {
	Host    string
	Uptime  string
	Results []resultSummary
}

type resultSummary struct {
	Result string
	Count  string
}

func (m *metrics) summary() *summary {
	p := message.NewPrinter(language.English)

	m.mu.Lock()
	defer m.mu.Unlock()

	s := &summary{Uptime: time.Since(m.start).Round(time.Second).String()}
	for _, result := range slices.Sorted(maps.Keys(m.results)) {
		s.Results = append(s.Results, resultSummary{
			Result: result, Count: p.Sprintf("%d", m.results[result]),
		})
	}
	slices.SortStableFunc(s.Results, func(a, b resultSummary) int {
		return m.results[b.Result] - m.results[a.Result]
	})
	return s
}

func (ex *exchange) handleHome(w http.ResponseWriter, r *http.Request) {
	s := ex.metrics.summary()
	s.Host = r.Host
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := homeTemplate.Execute(w, s); err != nil {
		ex.logger.Error("failed to render home page", "err", err)
	}
}

var homeTemplate = template.Must(template.New("home").Parse(`<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>magnolia-exchange</title>
<style>
:root { color-scheme: light dark; }
body { font: 1rem/1.5 ui-monospace, monospace; max-width: 44rem; margin: 3rem auto; padding: 0 1rem; }
h1, h2 { font-size: 1rem; margin-top: 3rem; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: right; font-weight: normal; padding: 0; }
th:first-child, td:first-child { text-align: left; }
p { overflow-wrap: anywhere; }
form { display: flex; flex-direction: column; align-items: flex-start; gap: 1rem; }
form div { align-self: stretch; }
form > label { display: flex; align-items: center; gap: 1ch; }
textarea, button, input, ::file-selector-button { font: inherit; }
textarea { display: block; box-sizing: border-box; width: 100%; height: 16rem; margin: 0.25rem 0 0; white-space: pre; }
button, ::file-selector-button { padding: 0 1ch; line-height: normal; }
::file-selector-button { margin: 0 1ch 0 0; }
input[type=checkbox] { margin: 0; }
pre { overflow-x: auto; }
</style>

<h1>magnolia-exchange</h1>

<p>This is an experiment that exchanges a valid certificate for a Merkle Tree
Certificate with the same names and the same public key.

<p>The Merkle Tree Certificate is for testing only. Its issuer is in the test
root store of the Chrome Quantum-resistant Root Program, which Chrome Canary
trusts only once it is enabled, following the
<a href="https://googlechrome.github.io/chromerootprogram/cqrp/testing/">testing instructions</a>.

<h2>Exchange a certificate</h2>

<form id="form">
<div>
<label for="chain">PEM certificate and its chain</label>
<textarea id="chain" required spellcheck="false" autocomplete="off" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
</div>
<input type="file" id="file" aria-label="PEM file of the certificate and its chain">
<label><input type="checkbox" id="properties"> produce a chain including certificate properties</label>
<button>Exchange</button>
</form>

<p id="status" role="status">

<div id="result" hidden>
<h2>Merkle Tree Certificate</h2>

<p><a id="url"></a>
<pre id="certificate"></pre>

<p id="landmark" hidden>The landmark-relative certificate will be at
<a id="landmark-url"></a> once a landmark covers the certificate, on
the next hour. It is much smaller, but requires clients aware of the
landmark.
</div>

<script>
const chain = document.getElementById("chain");
const status = document.getElementById("status");
const result = document.getElementById("result");
const url = document.getElementById("url");

document.getElementById("file").addEventListener("change", async (e) => {
	if (e.target.files.length > 0) chain.value = await e.target.files[0].text();
});

document.getElementById("form").addEventListener("submit", async (e) => {
	e.preventDefault();
	result.hidden = true;
	status.textContent = "Exchanging…";
	const headers = {};
	if (document.getElementById("properties").checked) {
		headers["Accept"] = "application/pem-certificate-chain-with-properties";
	}
	try {
		// The response redirects to the certificate, which is on another origin.
		const res = await fetch("/exchange", { method: "POST", body: chain.value, headers });
		const text = await res.text();
		if (!res.ok) {
			status.textContent = "Error " + res.status + ": " + text;
			return;
		}
		status.textContent = "";
		url.href = url.textContent = res.url;
		document.getElementById("certificate").textContent = text;
		// The certificate links to its landmark-relative version.
		const alternate = /<([^>]*)>\s*;\s*rel="?acme-optional-alternate"?/.exec(res.headers.get("Link") || "");
		const landmarkURL = document.getElementById("landmark-url");
		if (alternate) landmarkURL.href = landmarkURL.textContent = new URL(alternate[1], res.url).href;
		document.getElementById("landmark").hidden = !alternate;
		result.hidden = false;
	} catch (err) {
		status.textContent = "Error: " + err.message;
	}
});
</script>

<h2>From the command line</h2>

<pre>curl -L --data-binary @fullchain.pem \
    https://{{.Host}}/exchange</pre>

<p>To get the certificate along with its properties:

<pre>curl -L -D - --data-binary @fullchain.pem \
    -H "Accept: application/pem-certificate-chain-with-properties" \
    https://{{.Host}}/exchange</pre>

<p>The Merkle Tree Certificate expires in less than a week, whatever the
validity of the original. The original can be exchanged again until it
expires.

{{if .Results}}<h2>Requests, up for {{.Uptime}}</h2>

<table>
{{range .Results}}<tr><td>{{.Result}}<td>{{.Count}}
{{end}}</table>

{{end}}<p><a href="/metrics">Metrics</a>
`))
