package main

import (
	"log/slog"
	"net/http"
	"slices"

	"geomys.org/magnolia/internal/cosigners"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/tlogmirror"
	"github.com/prometheus/client_golang/prometheus"
)

// A mirrorRegistry turns the mirrors selected from the lists of cosigners
// into the mirrors of the sequencer and of the synchronizer.
//
// A mirror that is in two consecutive selections with the same name, key, and
// submission prefix keeps its [lockstep.Mirror], and so its state, even if
// its role changes. Any other mirror starts behind, and the synchronizer
// brings it to the latest checkpoint.
type mirrorRegistry struct {
	logger *slog.Logger
	client *http.Client

	// mirrors are the mirrors of the last selection, by verifier key and
	// submission prefix.
	mirrors map[[2]string]*lockstep.Mirror

	count     *prometheus.GaugeVec
	conflicts prometheus.Gauge
	missing   prometheus.Gauge
}

// newMirrorRegistry returns a mirrorRegistry. The mirror clients make their
// requests with client.
func newMirrorRegistry(logger *slog.Logger, client *http.Client) *mirrorRegistry {
	r := &mirrorRegistry{
		logger: logger,
		client: client,
		count: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "mirrors",
			Help: "Number of mirrors the issuance log is uploaded to, by role.",
		}, []string{"role"}),
		conflicts: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "mirror_conflicts",
			Help: "Number of mirrors in the Mirrors directory that have a different key or submission prefix in the list of cosigners.",
		}),
		missing: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "cosigner_mirrors_missing",
			Help: "Number of mirrors in CosignerMirrors that are not cosigning, because they are not in the lists, are not Usable, or are in conflict.",
		}),
	}
	r.count.WithLabelValues("cosigner")
	r.count.WithLabelValues("follower")
	return r
}

// Metrics returns the metrics to register for the mirrors.
func (r *mirrorRegistry) Metrics() []prometheus.Collector {
	return []prometheus.Collector{r.count, r.conflicts, r.missing}
}

// set returns the mirrors of a selection. Only one call to set may be active
// at a time.
func (r *mirrorRegistry) set(s *cosigners.Selection) *lockstep.MirrorSet {
	mirrors := make(map[[2]string]*lockstep.Mirror)
	convert := func(selected []cosigners.Mirror, role string) []*lockstep.Mirror {
		var ms []*lockstep.Mirror
		for _, sm := range selected {
			key := [2]string{sm.Verifier.String(), sm.SubmissionPrefix}
			m := r.mirrors[key]
			if m == nil {
				client, err := tlogmirror.NewClient(sm.SubmissionPrefix, sm.Verifier, r.client)
				if err != nil {
					r.logger.Error("couldn't use mirror", "mirror", sm.Verifier.Name(), "err", err)
					continue
				}
				m = lockstep.NewMirror(client)
				r.logger.Info("added mirror", "mirror", sm.Verifier.Name(),
					"submission_prefix", sm.SubmissionPrefix, "role", role)
			}
			mirrors[key] = m
			ms = append(ms, m)
		}
		r.count.WithLabelValues(role).Set(float64(len(ms)))
		return ms
	}
	set := &lockstep.MirrorSet{
		Cosigners: convert(s.Cosigners, "cosigner"),
		Followers: convert(s.Followers, "follower"),
	}
	for key, m := range r.mirrors {
		if mirrors[key] == nil {
			r.logger.Info("removed mirror", "mirror", m.Client().Verifier().Name(), "submission_prefix", key[1])
		}
	}
	r.mirrors = mirrors

	for _, id := range s.Conflicts {
		r.logger.Error("mirror in the Mirrors directory has a different key or submission prefix "+
			"in the Chrome list, won't be used as cosigner", "mirror", id)
	}
	for _, id := range s.Missing {
		r.logger.Warn("mirror in CosignerMirrors is not known", "mirror", id)
	}
	r.conflicts.Set(float64(len(s.Conflicts)))
	r.missing.Set(float64(len(s.Missing)))
	return set
}

// allMirrors returns the cosigners and the followers of set.
func allMirrors(set *lockstep.MirrorSet) []*lockstep.Mirror {
	return slices.Concat(set.Cosigners, set.Followers)
}
