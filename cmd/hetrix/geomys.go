package main

import (
	"slices"
	"strings"
	"time"

	ht "github.com/filippo-claude/hetrixtools-sync"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func main() {
	ht.Main(definitions)
}

func definitions(h *ht.Hetrix) {
	h.WebsiteDefaults(ht.Website{
		Locations:            []string{"new_york", "san_francisco", "amsterdam", "london", "tokyo"},
		Method:               "GET",
		AcceptedHTTPStatuses: []int{200},
		Timeout:              10 * time.Second,
		Frequency:            time.Minute,
		Tries:                3,
		TriggeringLocations:  3,
		RepeatTimes:          3,
		RepeatEvery:          20 * time.Minute,
		MaxRedirects:         5,
	})
	h.CronDefaults(ht.Cron{Interval: 15 * time.Minute})

	h.IgnoreExisting(func(m ht.ExistingMonitor) bool {
		return !slices.Contains(m.ContactLists, "CT log") &&
			!slices.Contains(m.ContactLists, "CT staging")
	})

	geomys := h.StatusPage(ht.StatusPage{Name: "Geomys Trust and Transparency Services"})
	magnolia := h.StatusPage(ht.StatusPage{Name: "Magnolia CA"})

	website := func(m ht.Website, pages []*ht.StatusPageRef) {
		if strings.HasPrefix(m.Target, "https://uptime.geomys.org/") {
			m.AlertAfter = 5 * time.Minute
			m.TriggeringLocations = 5
		}
		m.Public = len(pages) > 0
		ref := h.Website(m)
		for _, page := range pages {
			page.Add(ref)
		}
	}
	he := hetrixEnv{
		ProdWebsite: func(m ht.Website, pages ...*ht.StatusPageRef) {
			m.ContactList = "CT log"
			website(m, pages)
		},
		StagingWebsite: func(m ht.Website, pages ...*ht.StatusPageRef) {
			m.ContactList = "CT staging"
			website(m, pages)
		},
		Cron: func(m ht.Cron) {
			m.ContactList = "CT staging"
			h.Cron(m)
		},
	}

	node(he, geomys, "tuscolo", "navigli")
	node(he, geomys, "trastevere", "loreto")

	// Prometheus paging: the keyword is present only while Prometheus answers
	// and no severity=page alert is firing.
	he.StagingWebsite(ht.Website{
		Name:    "alerts.sunlight.geomys.org",
		Target:  "https://alerts.sunlight.geomys.org/",
		Keyword: "no_pages_firing",
	})

	he.ProdWebsite(ht.Website{
		Name:     "endpoint_uptime_24h.csv",
		Target:   "https://uptime.geomys.org/ct/24h/geomys.org",
		Category: "General",
	}, geomys)

	he.StagingWebsite(ht.Website{
		Name:    "witness.navigli.sunlight.geomys.org add-checkpoint",
		Target:  "https://uptime.geomys.org/witness/add-checkpoint/witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
		Keyword: "witness signature valid",
	})
	he.StagingWebsite(ht.Website{
		Name:    "witness.navigli.sunlight.geomys.org mirror submission",
		Target:  "https://uptime.geomys.org/mirror/check/oid/1.3.6.1.4.1.66252.128.0+48393f19",
		Keyword: "mirror signatures valid",
	})
	he.StagingWebsite(ht.Website{
		Name:    "witness.loreto.sunlight.geomys.org add-checkpoint",
		Target:  "https://uptime.geomys.org/witness/add-checkpoint/witness.loreto.sunlight.geomys.org+1dfe2dc3",
		Keyword: "witness signature valid",
	})
	he.StagingWebsite(ht.Website{
		Name:    "mirror.exp.magnolia-ca.dev mirror submission",
		Target:  "https://uptime.geomys.org/mirror/check/oid/1.3.6.1.4.1.66252.99999.3+d2982f98",
		Keyword: "mirror signatures valid",
	})

	he.ProdWebsite(ht.Website{
		Name:     "witness-golf.sunlight.geomys.org",
		Target:   "https://witness-golf.sunlight.geomys.org/health",
		Category: "Witness",
	}, geomys)
	he.ProdWebsite(ht.Website{
		Name:     "witness-golf.sunlight.geomys.org add-checkpoint",
		Target:   "https://uptime.geomys.org/witness/add-checkpoint/witness-golf.sunlight.geomys.org+285a8d9f",
		Keyword:  "witness signature valid",
		Category: "Witness",
	}, geomys)
	// TODO: switch to ProdWebsite.
	he.StagingWebsite(ht.Website{
		Name:     "witness.sunlight.geomys.org",
		Target:   "https://witness.sunlight.geomys.org/health",
		Category: "Witness",
	}, geomys)
	// TODO: switch to ProdWebsite.
	he.StagingWebsite(ht.Website{
		Name:     "witness.sunlight.geomys.org add-checkpoint",
		Target:   "https://uptime.geomys.org/witness/add-checkpoint/witness.sunlight.geomys.org+7c818224",
		Keyword:  "witness signature valid",
		Category: "Witness",
	}, geomys)

	// TODO: switch to ProdWebsite.
	he.StagingWebsite(ht.Website{
		Name:   "mirror.mtc.magnolia-ca.eu",
		Target: "https://mirror.mtc.magnolia-ca.eu/health",
	}, magnolia)
	// TODO: switch to ProdWebsite.
	he.StagingWebsite(ht.Website{
		Name:    "mirror.mtc.magnolia-ca.eu mirror submission",
		Target:  "https://uptime.geomys.org/mirror/check/oid/1.3.6.1.4.1.66252.100+7c8a7b2a",
		Keyword: "mirror signatures valid",
	}, magnolia)
	// The checkpoint of the uptime.geomys.org test log. /health covers all the
	// logs and witnesses of the host, not only the mirror.
	// TODO: switch to ProdWebsite.
	he.StagingWebsite(ht.Website{
		Name:    "mirror-100.mtc.magnolia-ca.eu",
		Target:  "https://mirror-100.mtc.magnolia-ca.eu/b32fbdc6f164bb966e2bbdb0c72f24adf6afc5f95f749d049e066b73c6b0ad3e/checkpoint",
		Keyword: "oid/1.3.6.1.4.1.66252.100",
	}, magnolia)
}

// hetrixEnv declares monitors. Alerts from ProdWebsite page, and alerts from
// StagingWebsite don't. A website is public if it is listed on any status page.
type hetrixEnv struct {
	ProdWebsite    func(m ht.Website, pages ...*ht.StatusPageRef)
	StagingWebsite func(m ht.Website, pages ...*ht.StatusPageRef)
	Cron           func(ht.Cron)
}

func node(h hetrixEnv, page *ht.StatusPageRef, prod, staging string) {
	// Trastevere's network is too unstable to page prod in < 3 minutes.
	if prod == "trastevere" {
		prodWebsite := h.ProdWebsite
		h.ProdWebsite = func(m ht.Website, pages ...*ht.StatusPageRef) {
			m.AlertAfter = 3 * time.Minute
			prodWebsite(m, pages...)
		}
	}

	h.ProdWebsite(ht.Website{
		Name:     prod + ".sunlight.geomys.org",
		Target:   "https://" + prod + ".sunlight.geomys.org/health",
		Category: cases.Title(language.English).String(prod),
	}, page)
	h.ProdWebsite(ht.Website{
		Name:     prod + ".skylight.geomys.org",
		Target:   "https://" + prod + ".skylight.geomys.org/health",
		Category: cases.Title(language.English).String(prod),
	}, page)
	h.StagingWebsite(ht.Website{
		Name:   staging + ".sunlight.geomys.org",
		Target: "https://" + staging + ".sunlight.geomys.org/health",
	})

	h.ProdWebsite(ht.Website{
		Name:     prod + ".skylight.geomys.org logs.json",
		Target:   "https://" + prod + ".skylight.geomys.org/logs.json",
		Keyword:  "Geomys",
		Category: cases.Title(language.English).String(prod),
	}, page)

	h.Cron(ht.Cron{
		Name: prod + " partial-aftersun",
	})
	h.Cron(ht.Cron{
		Name: staging + " partial-aftersun",
	})

	h.Cron(ht.Cron{
		Name:     prod + " heliograph-dashboard",
		Interval: 5 * time.Minute,
		Grace:    15 * time.Minute,
	})

	for _, shard := range []string{
		"2026h2",
		"2027h1",
		"2027h2",
		"2028h1",
		"2028h2",
	} {
		h.ProdWebsite(ht.Website{
			Name: prod + shard + ".sunlight.geomys.org",
			Target: "https://uptime.geomys.org/ct/add-pre-chain/" +
				prod + shard + ".sunlight.geomys.org",
			Keyword:  "SCT verified and included",
			Category: cases.Title(language.English).String(prod) + " shards",
		}, page)

		h.StagingWebsite(ht.Website{
			Name: staging + shard + ".sunlight.geomys.org",
			Target: "https://uptime.geomys.org/ct/add-pre-chain/" +
				staging + shard + ".sunlight.geomys.org",
			Keyword: "SCT verified and included",
		})
	}
}
