package signer_test

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/signer"
	"geomys.org/magnolia/internal/signer/simdisk"
	"golang.org/x/mod/sumdb/tlog"
)

var emptyHash = tlog.Hash(sha256.Sum256(nil))

// TestScript runs the scripts in testdata/script against a signer with a
// simulated disk and HSM.
//
// Each line is a step, and # starts a comment. The keys are ca and evidence,
// which are ML-DSA-44, and ed25519. The evidence key can only sign the evidence
// log, and only the ca key can sign CRLs. The logs can have any name.
//
// A tree is written as its size, optionally followed by ~N if its entries
// starting at index N are different from those of the main version of the log.
// For example, 5 and 8 are consistent, while 5 and 8~3 are a split view.
//
// # Requests
//
//	update LOG=[OLD..]TREE... [MODIFIER] -> RESULT
//	checkpoint KEY LOG [TREE] -> RESULT
//	subtree KEY LOG START END [of=TREE] [~FORK] [MODIFIER] -> RESULT
//	crl KEY MESSAGE -> RESULT
//	heads [LOG=TREE...]
//
// OLD defaults to the size of the head. The result is ok, conflict,
// inconsistent, not-found, forbidden, or error. The modifiers are no-proof,
// extra-proof, bad-proof, and bad-hash, and apply to the last log.
//
// TREE defaults to the head. With ~FORK, the request has the head, but the
// subtree and the proof are from a fork of it.
//
// MESSAGE is one of [crlMessages]. Not all of them are CRLs.
//
// # Faults
//
//	fail [N] KIND FILE
//	cut-before [N] KIND FILE
//	cut-after [N] KIND FILE
//	fail hsm
//
// The first three select the Nth operation from here on, by default the first
// one, of the given kind on the given file. The kinds are those of
// [simdisk.Op], and any. The files are db, journal, and any. The operation will
// fail, or the power will be cut before or after it. Only one fault can be
// waiting to happen.
//
//	restart [-> error]
//	power-cut SEED [-> error]
//	stop
//
// "restart" kills the signer and starts it again, without cutting the power.
// "power-cut" cuts the power, if a fault didn't already, and turns it back on.
// SEED selects which changes survive, out of those that were not synced. With 0
// none do, and with 1 they all do.
//
// # Invariants
//
// After every step, the heads are checked against a model of the signer. A step
// also fails if a request has a different result than the model, unless a fault
// happened. After a database error, all requests must fail until a restart.
//
// See [world.checkSigned] for the invariants of every signature.
func TestScript(t *testing.T) {
	files, err := filepath.Glob("testdata/script/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatal("no scripts", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".txt"), func(t *testing.T) {
			t.Parallel()
			script, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			w := newWorld(t, 0)
			for i, line := range strings.Split(string(script), "\n") {
				if _, err := w.step(line); err != nil {
					t.Fatalf("%s:%d: %s\n\t%v", file, i+1, line, err)
				}
			}
			if w.fault != "" {
				t.Errorf("fault didn't happen: %s", w.fault)
			}
		})
	}
}

// step runs a line of a script. It returns the line with the actual result.
func (w *world) step(line string) (string, error) {
	line, _, _ = strings.Cut(line, "#")
	step, want, _ := strings.Cut(line, "->")
	step, want = strings.TrimSpace(step), strings.TrimSpace(want)
	args := strings.Fields(step)
	if len(args) == 0 {
		return line, nil
	}
	w.faulted = false
	result, err := w.run(args[0], args[1:])
	if result != "" && result != "ok" || want != "" {
		line = step + " -> " + result
	}
	if err == nil {
		err = errors.Join(w.violations...)
	}
	if err == nil && want != "" && result != want {
		err = fmt.Errorf("got %s", result)
	}
	if err == nil && w.s != nil && !w.broken && !w.disk.Off() {
		err = w.checkHeads()
	}
	return line, err
}

func (w *world) run(name string, args []string) (result string, err error) {
	switch name {
	case "fail", "cut-before", "cut-after":
		return "", w.setFault(name, args)
	case "restart", "power-cut", "stop":
		return w.restart(name, args)
	}
	if w.s == nil {
		return "", errors.New("the signer is not running")
	}
	var expected string
	switch name {
	case "update":
		result, expected, err = w.update(args)
	case "checkpoint":
		result, expected, err = w.checkpoint(args)
	case "subtree":
		result, expected, err = w.subtree(args)
	case "crl":
		result, expected, err = w.signCRL(args)
	case "heads":
		return "", w.checkHeadsAre(args)
	default:
		err = fmt.Errorf("unknown step %q", name)
	}
	if err != nil {
		return "", err
	}
	switch {
	case w.broken && result != "error" && !w.disk.Off():
		return result, fmt.Errorf("signer returned %s after a database error", result)
	case w.broken, w.disk.Off():
	case result == "error" && w.faulted:
		w.broken = true
	case result != expected:
		return result, fmt.Errorf("signer returned %s, expected %s", result, expected)
	}
	return result, nil
}

func (w *world) setFault(name string, args []string) error {
	if len(args) == 1 && args[0] == "hsm" && name == "fail" {
		w.failHSM = true
		return nil
	}
	n := 1
	if len(args) == 3 {
		var err error
		if n, err = strconv.Atoi(args[0]); err != nil {
			return err
		}
		args = args[1:]
	}
	if len(args) != 2 {
		return errors.New("invalid arguments")
	}
	kind, file := args[0], map[string]string{"db": "signer.db", "journal": "signer.db-journal", "any": ""}[args[1]]
	fault := map[string]simdisk.Fault{
		"fail": simdisk.Error, "cut-before": simdisk.CutBefore, "cut-after": simdisk.CutAfter}[name]
	w.fault = strings.Join(append([]string{name}, args...), " ")
	w.disk.SetHook(func(op simdisk.Op) simdisk.Fault {
		if kind != "any" && op.Kind != kind || file != "" && op.File != file {
			return simdisk.None
		}
		if n--; n != 0 {
			return simdisk.None
		}
		w.fault, w.faulted = "", true
		return fault
	})
	return nil
}

func (w *world) restart(name string, args []string) (string, error) {
	switch {
	case name == "stop":
		w.stop()
		return "", nil
	case name == "power-cut":
		if len(args) != 1 {
			return "", errors.New("invalid arguments")
		}
		seed, err := strconv.ParseUint(args[0], 10, 64)
		if err != nil {
			return "", err
		}
		w.disk.Reseed(seed)
		w.disk.PowerCut()
	case w.disk.Off():
		return "", errors.New("the power is out")
	default:
		w.disk.Kill()
	}
	if err := w.start(); err != nil {
		if !w.faulted {
			return "", fmt.Errorf("couldn't start: %w", err)
		}
		return "error", nil
	}
	return "ok", nil
}

func (w *world) update(args []string) (result, expected string, err error) {
	modifier := ""
	expected = "ok"
	next := maps.Clone(w.heads)
	var updates []signer.LogUpdate
	for _, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok {
			modifier = arg
			continue
		}
		head, ok := next[name]
		if !ok {
			head = tree{0, noFork}
		}
		old, value, hasOld := strings.Cut(value, "..")
		if !hasOld {
			old, value = strconv.FormatInt(head.n, 10), old
		}
		oldSize, err := strconv.ParseInt(old, 10, 64)
		if err != nil {
			return "", "", err
		}
		t, err := parseTree(value)
		if err != nil {
			return "", "", err
		}
		u := signer.LogUpdate{Origin: origin(name), OldSize: oldSize, Tree: w.hash(name, t)}
		if 0 < oldSize && oldSize < t.n {
			if u.Proof, err = tlog.ProveTree(t.n, oldSize, w.version(name, t)); err != nil {
				return "", "", err
			}
		}
		updates = append(updates, u)
		switch {
		case expected != "ok":
		case oldSize != head.n:
			expected = "conflict"
		case !t.extends(head):
			expected = "inconsistent"
		default:
			next[name] = t
		}
	}
	if len(updates) == 0 {
		return "", "", errors.New("no logs")
	}
	if u := &updates[len(updates)-1]; modifier != "" {
		if u.OldSize == 0 && modifier == "bad-hash" {
			return "", "", errors.New("any hash is valid for the first tree of a log")
		}
		if err := mangle(modifier, (*[]tlog.Hash)(&u.Proof), &u.Tree.Hash); err != nil {
			return "", "", err
		}
		if expected == "ok" {
			expected = "inconsistent"
		}
	}
	result = w.post("/update", signer.UpdateRequest{Logs: updates}, &signer.UpdateResponse{})
	switch {
	case expected != "ok" || w.broken && !w.disk.Off():
	case w.disk.Off() || result == "error":
		// The power might have been cut before the client got the response.
		w.maybe = next
	case result == "ok":
		w.heads = next
	}
	return result, expected, nil
}

// mangle breaks a proof or the hash it is for.
func mangle(modifier string, proof *[]tlog.Hash, hash *tlog.Hash) error {
	*proof = slices.Clone(*proof)
	switch modifier {
	case "bad-hash":
		hash[0] ^= 1
	case "extra-proof":
		*proof = append(*proof, tlog.Hash{})
	case "no-proof", "bad-proof":
		if len(*proof) == 0 {
			return errors.New("the proof is already empty")
		}
		if modifier == "no-proof" {
			*proof = nil
		} else {
			(*proof)[0][0] ^= 1
		}
	default:
		return fmt.Errorf("unknown modifier %q", modifier)
	}
	return nil
}

func (w *world) checkpoint(args []string) (result, expected string, err error) {
	if len(args) != 2 && len(args) != 3 {
		return "", "", errors.New("invalid arguments")
	}
	k, log := w.keys[args[0]], args[1]
	if k == nil {
		return "", "", errors.New("unknown key")
	}
	head, ok := w.heads[log]
	if !ok {
		head.fork = noFork
	}
	t := head
	if len(args) == 3 {
		if t, err = parseTree(args[2]); err != nil {
			return "", "", err
		}
	}
	switch {
	case k.log != "" && k.log != log:
		expected = "forbidden"
	case !ok:
		expected = "not-found"
	case t != head:
		expected = "conflict"
	case w.failHSM:
		expected = "error"
	default:
		expected = "ok"
	}
	var resp signer.SignCheckpointResponse
	result = w.post("/sign-checkpoint", signer.SignCheckpointRequest{
		Key: k.id(), Origin: origin(log), Tree: w.hash(log, t)}, &resp)
	if result == "ok" {
		v, err := torchwood.NewCosignatureVerifierFromKey(k.name, k.Public())
		if err != nil {
			return "", "", err
		}
		c := torchwood.Checkpoint{Origin: origin(log), Tree: tlog.Tree(w.hash(log, t))}
		if !v.Verify([]byte(c.String()), resp.Signature) {
			return "", "", errors.New("signature doesn't verify")
		}
	}
	return result, expected, nil
}

func (w *world) subtree(args []string) (result, expected string, err error) {
	if len(args) < 4 {
		return "", "", errors.New("invalid arguments")
	}
	k, log := w.keys[args[0]], args[1]
	if k == nil {
		return "", "", errors.New("unknown key")
	}
	start, err1 := strconv.ParseInt(args[2], 10, 64)
	end, err2 := strconv.ParseInt(args[3], 10, 64)
	if err := errors.Join(err1, err2); err != nil {
		return "", "", err
	}
	head, ok := w.heads[log]
	if !ok {
		head = tree{end, noFork}
	}
	t, modifier := head, ""
	reqTree := head
	for _, arg := range args[4:] {
		if of, ok := strings.CutPrefix(arg, "of="); ok {
			if t, err = parseTree(of); err != nil {
				return "", "", err
			}
			reqTree = t
		} else if fork, ok := strings.CutPrefix(arg, "~"); ok {
			if t.fork, err = strconv.ParseInt(fork, 10, 64); err != nil {
				return "", "", err
			}
			t = t.prefix(t.n)
		} else {
			modifier = arg
		}
	}
	req := signer.SignSubtreeRequest{Key: k.id(), Origin: origin(log), Tree: w.hash(log, reqTree), Start: start, End: end}
	valid := torchwood.ValidSubtree(start, end) && end <= t.n && t == reqTree
	if torchwood.ValidSubtree(start, end) && start < end && end <= t.n {
		if req.Hash, err = torchwood.SubtreeHash(start, end, w.version(log, t)); err != nil {
			return "", "", err
		}
		if req.Proof, err = torchwood.ProveSubtree(t.n, start, end, w.version(log, t)); err != nil {
			return "", "", err
		}
	}
	if modifier != "" {
		valid = false
		if err := mangle(modifier, (*[]tlog.Hash)(&req.Proof), &req.Hash); err != nil {
			return "", "", err
		}
	}
	switch {
	case k.log != "" && k.log != log:
		expected = "forbidden"
	case !ok:
		expected = "not-found"
	case reqTree != head:
		expected = "conflict"
	case !valid:
		expected = "inconsistent"
	case w.failHSM, args[0] == "ed25519": // Ed25519 keys can't sign subtrees
		expected = "error"
	default:
		expected = "ok"
	}
	var resp signer.SignSubtreeResponse
	result = w.post("/sign-subtree", req, &resp)
	if result == "ok" {
		v, err := torchwood.NewCosignatureVerifierFromKey(k.name, k.Public())
		if err != nil {
			return "", "", err
		}
		if !v.VerifySubtreeRaw(origin(log), start, end, req.Hash, resp.Signature) {
			return "", "", errors.New("signature doesn't verify")
		}
	}
	return result, expected, nil
}

// checkHeadsAre checks the heads that are listed in a script. [world.step]
// already checks the model against the signer.
func (w *world) checkHeadsAre(args []string) error {
	want := make(map[string]tree)
	for _, arg := range args {
		name, value, _ := strings.Cut(arg, "=")
		t, err := parseTree(value)
		if err != nil {
			return err
		}
		want[name] = t
	}
	if err := w.checkHeads(); err != nil {
		return err
	}
	if !maps.Equal(w.heads, want) {
		return fmt.Errorf("heads are %v", w.heads)
	}
	return nil
}

var (
	exploreFor   = flag.Duration("explore", 2*time.Second, "how long TestExplore generates random scripts for")
	exploreSeed  = flag.Uint64("explore-seed", 0, "run a single random script with this seed")
	exploreSteps = flag.Int("explore-steps", 60, "number of steps in each random script")
)

// TestExplore runs random scripts. If one fails, it prints the steps, ready to
// be added to testdata/script.
//
// To run it overnight, use
//
//	go test ./internal/signer -run TestExplore -explore 8h -timeout 0
func TestExplore(t *testing.T) {
	t.Parallel()
	if *exploreSeed != 0 {
		t.Log(strings.Join(explore(t, *exploreSeed), "\n"))
		return
	}
	stop := time.Now().Add(*exploreFor)
	for i := range 4 {
		t.Run(fmt.Sprint("worker=", i), func(t *testing.T) {
			t.Parallel()
			var scripts int
			for time.Now().Before(stop) && !t.Failed() {
				seed := rand.Uint64()
				t.Run(fmt.Sprint("seed=", seed), func(t *testing.T) {
					explore(t, seed)
				})
				scripts++
			}
			t.Logf("ran %d scripts", scripts)
		})
	}
}

func explore(t *testing.T, seed uint64) (steps []string) {
	r := rand.New(rand.NewPCG(seed, 0))
	w := newWorld(t, seed)
	run := func(step string) bool {
		got, err := w.step(step)
		steps = append(steps, got)
		if err != nil {
			t.Errorf("-explore-seed=%d: %v\n%s", seed, err, strings.Join(steps, "\n"))
		}
		return err == nil
	}
	for range *exploreSteps {
		if !run(w.randomStep(r)) {
			return steps
		}
	}
	// Whatever happened, the signer must be able to recover, and to sign.
	w.disk.SetHook(nil)
	w.fault, w.failHSM = "", false
	if !run(fmt.Sprintf("power-cut %d", r.Uint64())) {
		return steps
	}
	for _, log := range []string{"issuance", "evidence"} {
		head := w.head(log)
		head.n += 10
		if !run(fmt.Sprintf("update %s=%v -> ok", log, head)) || !run("checkpoint ca "+log+" -> ok") {
			return steps
		}
	}
	return steps
}

func (w *world) head(log string) tree {
	if t, ok := w.heads[log]; ok {
		return t
	}
	return tree{0, noFork}
}

// randomStep returns a step for [explore].
func (w *world) randomStep(r *rand.Rand) string {
	oneOf := func(s ...string) string { return s[r.IntN(len(s))] }
	if w.disk.Off() || w.s == nil || w.broken && r.IntN(4) != 0 {
		if !w.disk.Off() && r.IntN(2) == 0 {
			return "restart"
		}
		return fmt.Sprintf("power-cut %d", oneOfInt(r, 0, 1, r.Uint64()))
	}
	log := oneOf("issuance", "evidence")
	// extend returns a tree that extends the head, or that forks it.
	extend := func(log string) string {
		t := w.head(log)
		if r.IntN(6) == 0 {
			t.fork = r.Int64N(t.n + 1)
		}
		t.n = min(t.n+r.Int64N(6), 1000)
		if r.IntN(10) == 0 {
			t.n = r.Int64N(t.n + 1)
		}
		return t.prefix(t.n).String()
	}
	switch n := r.IntN(100); {
	case n < 25:
		return fmt.Sprintf("update issuance=%s evidence=%s", extend("issuance"), extend("evidence"))
	case n < 32:
		return fmt.Sprintf("update %s=%s", log, extend(log))
	case n < 34:
		// The second update is relative to the head after the first one.
		return fmt.Sprintf("update %s=%s %s=%s", log, extend(log), log, extend(log))
	case n < 37 && w.head(log).n > 0:
		return fmt.Sprintf("update %s=%s %s", log, extend(log), oneOf("bad-hash", "extra-proof"))
	case n < 40:
		return fmt.Sprintf("update %s=%d..%s", log, r.Int64N(w.head(log).n+2), extend(log))
	case n < 65:
		key := oneOf("ca", "ca", "evidence", "ed25519")
		if r.IntN(4) == 0 {
			return fmt.Sprintf("checkpoint %s %s %s", key, log, extend(log))
		}
		return fmt.Sprintf("checkpoint %s %s", key, log)
	case n < 75:
		end := r.Int64N(w.head(log).n+2) + 1
		start := (end - 1) &^ (1<<r.IntN(4) - 1)
		if r.IntN(4) == 0 {
			start = 0
		}
		return strings.TrimSpace(fmt.Sprintf("subtree %s %s %d %d %s", oneOf("ca", "evidence", "ed25519"), log, start, end,
			oneOf("", "", "", "bad-hash", "extra-proof", "of="+extend(log), fmt.Sprintf("~%d", r.Int64N(end)))))
	case n < 80:
		return "restart"
	case n < 84:
		return fmt.Sprintf("power-cut %d", oneOfInt(r, 0, 1, r.Uint64()))
	case n < 86:
		return "fail hsm"
	case n < 89:
		return "crl " + oneOf("ca", "ca", "ca", "evidence", "ed25519") + " " +
			oneOf(slices.Sorted(maps.Keys(crlMessages()))...)
	default:
		if w.fault != "" {
			return "checkpoint ca " + log
		}
		return fmt.Sprintf("%s %d %s %s", oneOf("fail", "fail", "cut-before", "cut-after"), 1+r.IntN(12),
			oneOf("any", "sync", "sync", "write"), oneOf("any", "db", "journal"))
	}
}

func oneOfInt(r *rand.Rand, n ...uint64) uint64 { return n[r.IntN(len(n))] }
