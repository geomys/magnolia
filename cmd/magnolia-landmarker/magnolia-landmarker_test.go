package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"geomys.org/magnolia/internal/landmark"
)

func TestWriteMetrics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "landmarker.prom")
	check := func(landmarks landmark.Sequence, allocated bool, want string) {
		t.Helper()
		if err := writeMetrics(path, "66252.1", landmarks, allocated); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("got metrics:\n%s\nwant:\n%s", got, want)
		}
	}

	// The oldest of the three landmarks is the newest expired one.
	expiry := time.Unix(1800000000, 0)
	landmarks := landmark.Sequence{
		{Number: 7, TreeSize: 1000, Expiry: expiry.Add(2 * time.Hour)},
		{Number: 6, TreeSize: 600, Expiry: expiry.Add(time.Hour)},
		{Number: 5, TreeSize: 250, Expiry: expiry},
	}
	const afterAllocation = `# HELP magnolia_landmarker_active_landmarks Landmarks that have not expired.
# TYPE magnolia_landmarker_active_landmarks gauge
magnolia_landmarker_active_landmarks{ca="66252.1"} 2
# HELP magnolia_landmarker_allocated_entries Entries of the landmark allocated by the last run, or zero if it allocated none.
# TYPE magnolia_landmarker_allocated_entries gauge
magnolia_landmarker_allocated_entries{ca="66252.1"} 400
# HELP magnolia_landmarker_latest_landmark Number of the latest landmark.
# TYPE magnolia_landmarker_latest_landmark gauge
magnolia_landmarker_latest_landmark{ca="66252.1"} 7
# HELP magnolia_landmarker_latest_tree_size Tree size of the latest landmark.
# TYPE magnolia_landmarker_latest_tree_size gauge
magnolia_landmarker_latest_tree_size{ca="66252.1"} 1000
# HELP magnolia_landmarker_success Whether the last run finished without errors.
# TYPE magnolia_landmarker_success gauge
magnolia_landmarker_success{ca="66252.1"} 1
`
	check(landmarks, true, afterAllocation)

	// A run that allocated nothing reports the same sequence with no
	// allocated entries.
	check(landmarks, false, strings.Replace(afterAllocation,
		`allocated_entries{ca="66252.1"} 400`, `allocated_entries{ca="66252.1"} 0`, 1))

	// A successful run on an empty log leaves landmark zero alone.
	check(landmark.New(), false, `# HELP magnolia_landmarker_active_landmarks Landmarks that have not expired.
# TYPE magnolia_landmarker_active_landmarks gauge
magnolia_landmarker_active_landmarks{ca="66252.1"} 0
# HELP magnolia_landmarker_allocated_entries Entries of the landmark allocated by the last run, or zero if it allocated none.
# TYPE magnolia_landmarker_allocated_entries gauge
magnolia_landmarker_allocated_entries{ca="66252.1"} 0
# HELP magnolia_landmarker_latest_landmark Number of the latest landmark.
# TYPE magnolia_landmarker_latest_landmark gauge
magnolia_landmarker_latest_landmark{ca="66252.1"} 0
# HELP magnolia_landmarker_latest_tree_size Tree size of the latest landmark.
# TYPE magnolia_landmarker_latest_tree_size gauge
magnolia_landmarker_latest_tree_size{ca="66252.1"} 0
# HELP magnolia_landmarker_success Whether the last run finished without errors.
# TYPE magnolia_landmarker_success gauge
magnolia_landmarker_success{ca="66252.1"} 1
`)

	// A failed run replaces the metrics of the previous one.
	check(nil, false, `# HELP magnolia_landmarker_success Whether the last run finished without errors.
# TYPE magnolia_landmarker_success gauge
magnolia_landmarker_success{ca="66252.1"} 0
`)
}
