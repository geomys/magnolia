package landmark_test

import (
	"strings"
	"testing"
	"time"

	"geomys.org/magnolia/internal/landmark"
	"geomys.org/magnolia/internal/mtc"
)

// example is the example of c2sp.org/mtc-tlog@v0.2.0.
const example = "42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n1220000 1699999000\n"

func TestParse(t *testing.T) {
	s, err := landmark.Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 4 {
		t.Fatalf("got %d landmarks, want 4", len(s))
	}
	if l := s[0]; l.Number != 42 || l.TreeSize != 1234567 || l.Expiry.Unix() != 1700009800 {
		t.Errorf("latest landmark is %+v", l)
	}
	if l := s[3]; l.Number != 39 || l.TreeSize != 1220000 || l.Expiry.Unix() != 1699999000 {
		t.Errorf("oldest landmark is %+v", l)
	}
	if s.TreeSize() != 1234567 {
		t.Errorf("TreeSize is %d", s.TreeSize())
	}
	if got := string(s.Bytes()); got != example {
		t.Errorf("Bytes is %q, want %q", got, example)
	}

	if got := string(landmark.New().Bytes()); got != "0\n0 0\n" {
		t.Errorf("the sequence with no landmarks is %q", got)
	}
	for _, valid := range []string{
		"0\n0 0\n",
		"1\n5 100\n0 0\n",
		"7\n5 100\n",
		"7\n5 100\n4 100\n",
		"281474976710655\n281474976710655 9223372036854775807\n",
	} {
		s, err := landmark.Parse([]byte(valid))
		if err != nil {
			t.Errorf("Parse(%q): %v", valid, err)
		} else if got := string(s.Bytes()); got != valid {
			t.Errorf("Parse(%q).Bytes() is %q", valid, got)
		}
	}

	for _, invalid := range []string{
		"",
		"42\n",
		"42",
		"42\n5 100",
		"42\n5 100\n\n",
		"\n42\n5 100\n",
		"42\n5 100\n \n",
		"42\n5  100\n",
		"42\n5 100 \n",
		"42\n 5 100\n",
		"42 \n5 100\n",
		"42\n5\n",
		"42\n5 100 7\n",
		"42\r\n5 100\r\n",
		"+42\n5 100\n",
		"042\n5 100\n",
		"42\n05 100\n",
		"42\n5 0100\n",
		"42\n5 -100\n",
		"42\n0x5 100\n",
		"281474976710656\n5 100\n",
		"42\n281474976710656 100\n",
		"42\n5 9223372036854775808\n",
		// More lines than the landmarks from the latest down to zero.
		"1\n5 100\n0 0\n0 0\n",
		"0\n5 100\n0 0\n",
		// Tree sizes must decrease, and expiration times must not increase.
		"42\n5 100\n5 100\n",
		"42\n5 100\n6 100\n",
		"42\n5 100\n4 101\n",
		// Landmark zero, and only landmark zero, is 0 0.
		"0\n5 100\n",
		"0\n0 100\n",
		"1\n5 100\n0 1\n",
		"1\n5 100\n1 0\n",
		"42\n0 0\n",
		"42\n5 100\n0 0\n",
	} {
		if s, err := landmark.Parse([]byte(invalid)); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", invalid, s)
		}
	}
}

func TestSubtree(t *testing.T) {
	// Landmark 1 covers [0, 1), landmark 2 [1, 13), landmark 3 [13, 14), and
	// landmark 4 [14, 300).
	s, err := landmark.Parse([]byte("4\n300 500\n14 400\n13 300\n1 200\n0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		number, start, end int64
		ok                 bool
	}
	for _, tt := range []struct {
		index int64
		want  result
	}{
		{0, result{1, 0, 1, true}},
		// [1, 13) is covered by [0, 8) and [8, 13).
		{1, result{2, 0, 8, true}},
		{7, result{2, 0, 8, true}},
		{8, result{2, 8, 13, true}},
		{12, result{2, 8, 13, true}},
		{13, result{3, 13, 14, true}},
		// [14, 300) is covered by [0, 256) and [256, 300).
		{14, result{4, 0, 256, true}},
		{255, result{4, 0, 256, true}},
		{256, result{4, 256, 300, true}},
		{299, result{4, 256, 300, true}},
		// No landmark yet.
		{300, result{}},
		{1 << 40, result{}},
		{-1, result{}},
	} {
		l, start, end, ok := s.Subtree(tt.index)
		if got := (result{l.Number, start, end, ok}); got != tt.want {
			t.Errorf("Subtree(%d) = %+v, want %+v", tt.index, got, tt.want)
		}
	}

	// The subtrees of the oldest landmark start at the tree size of a
	// landmark that is not in the sequence.
	s, err = landmark.Parse([]byte("4\n300 500\n14 400\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int64{0, 13} {
		if l, start, end, ok := s.Subtree(index); ok {
			t.Errorf("Subtree(%d) = landmark %d, [%d, %d), but landmark 2 is not in the sequence", index, l.Number, start, end)
		}
	}
	if l, start, end, ok := s.Subtree(14); !ok || l != s[0] || start != 0 || end != 256 {
		t.Errorf("Subtree(14) = %+v, [%d, %d), %v", l, start, end, ok)
	}
	if _, _, _, ok := landmark.New().Subtree(0); ok {
		t.Error("an entry has a landmark in a sequence with no landmarks")
	}
}

func TestNext(t *testing.T) {
	const period = int64(mtc.ValidityPeriod / time.Second)
	at := func(seconds int64) time.Time { return time.Unix(seconds, 0) }
	next := func(s landmark.Sequence, treeSize, signed int64) landmark.Sequence {
		t.Helper()
		before := string(s.Bytes())
		n, err := s.Next(treeSize, at(signed))
		if err != nil {
			t.Fatal(err)
		}
		if string(s.Bytes()) != before {
			t.Fatal("Next modified its receiver")
		}
		return n
	}
	lines := func(s landmark.Sequence) string {
		return strings.ReplaceAll(strings.TrimSuffix(string(s.Bytes()), "\n"), "\n", " / ")
	}
	expect := func(s landmark.Sequence, want string) {
		t.Helper()
		if got := lines(s); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}

	// The first landmark covers the log up to the checkpoint, and expires a
	// validity period after the checkpoint was signed.
	s := next(landmark.New(), 4, 1000)
	expect(s, "1 / 4 577000 / 0 0")
	if period != 576000 {
		t.Fatalf("the validity period is %d seconds", period)
	}

	// Without new entries, there is no new landmark.
	s = next(s, 4, 4600)
	expect(s, "1 / 4 577000 / 0 0")

	// Every call that finds new entries allocates a landmark.
	s = next(s, 10, 4600)
	s = next(s, 11, 4601)
	expect(s, "3 / 11 580601 / 10 580600 / 4 577000 / 0 0")

	// A landmark can't expire before the previous one. It would if the clock
	// of the CA went back between their checkpoints.
	if n, err := s.Next(12, at(4600)); err == nil {
		t.Errorf("Next with an earlier checkpoint = %s, want an error", lines(n))
	}
	// Without new entries there is no landmark, and no error.
	expect(next(s, 11, 4000), "3 / 11 580601 / 10 580600 / 4 577000 / 0 0")
	// Two landmarks can expire at the same time.
	s = next(s, 12, 4601)
	expect(s, "4 / 12 580601 / 11 580601 / 10 580600 / 4 577000 / 0 0")

	// A landmark is active until its expiration time, included. The newest
	// expired landmark stays.
	s = next(s, 12, 577000)
	expect(s, "4 / 12 580601 / 11 580601 / 10 580600 / 4 577000 / 0 0")
	s = next(s, 12, 577001)
	expect(s, "4 / 12 580601 / 11 580601 / 10 580600 / 4 577000")
	s = next(s, 12, 580601)
	expect(s, "4 / 12 580601 / 11 580601 / 10 580600")
	s = next(s, 20, 580602)
	expect(s, "5 / 20 1156602 / 12 580601")

	// When every landmark expired, only the latest is left, and the next one
	// follows it.
	s = next(s, 20, 2000000)
	expect(s, "5 / 20 1156602")
	s = next(s, 21, 2000000)
	expect(s, "6 / 21 2576000 / 20 1156602")

	// The log can't shrink.
	if n, err := s.Next(20, at(2000000)); err == nil {
		t.Errorf("Next with a smaller tree = %s, want an error", lines(n))
	}
	if n, err := s.Next(1<<48, at(2000000)); err == nil {
		t.Errorf("Next with a tree of 2^48 entries = %s, want an error", lines(n))
	}
}
