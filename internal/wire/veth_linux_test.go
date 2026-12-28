package wire

import (
	"bufio"
	"crypto/tls"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const roleEnv = "WIRE_VETH_ROLE"

// TestVeth runs the real packet socket and the real lockdown script on a
// virtual cable, with an ordinary kernel TCP client at the other end. The test
// binary re-runs itself in fresh namespaces, so it needs no root.
func TestVeth(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "host":
		vethHost(t)
		return
	case "server":
		vethServer(t)
		return
	}
	for _, tool := range []string{"ip", "tc", "nft", "ethtool", "nsenter", "setpriv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestVeth$", "-test.v")
	cmd.Env = append(os.Environ(), roleEnv+"=host")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("%v (if user namespaces are blocked, run this test as root)", err)
	}
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// vethHost is the rest of the machine: it sets up the card's namespace, starts
// the server in it, and connects over kernel TCP from the other end.
func vethHost(t *testing.T) {
	if err := syscall.Mount("tmpfs", "/run", "tmpfs", 0, ""); err != nil { // for /run/netns
		t.Fatal(err)
	}
	sh(t, "ip", "link", "add", "eth0", "type", "veth", "peer", "name", "c0")
	sh(t, "ethtool", "-K", "c0", "tx", "off") // veth skips checksums otherwise
	sh(t, "ip", "addr", "add", clientIP.String(), "dev", "c0")
	sh(t, "ip", "link", "set", "c0", "up")
	sh(t, "../../cmd/magnolia-signer/deploy/lockdown.sh", "eth0", "card")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inCard := func(args ...string) []string { return append([]string{"--net=/run/netns/card"}, args...) }
	sh(t, "nsenter", inCard("ip", "link", "set", "eth0", "up")...)
	srv := exec.Command("nsenter", inCard("setpriv", "--bounding-set=-all,+net_raw", exe, "-test.run=^TestVeth$", "-test.v")...)
	srv.Env = append(os.Environ(), roleEnv+"=server")
	srv.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	srv.Stderr = os.Stderr
	stdout, err := srv.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	for in := bufio.NewScanner(stdout); ; {
		if !in.Scan() {
			t.Fatal("server failed")
		}
		if in.Text() == "ready" {
			break
		}
		t.Log("server: ", in.Text())
	}

	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
	}}
	cardReceives := func() int { return inReceives(t, sh(t, "nsenter", inCard("cat", "/proc/net/snmp")...)) }

	get(t, c, "/blob", 1<<20)
	if n := cardReceives(); n != 0 {
		t.Errorf("kernel IP code saw %d packets from the card, want 0", n)
	}
	if inReceives(t, sh(t, "cat", "/proc/net/snmp")) == 0 {
		t.Error("the host counted no packets either, so the check proves nothing")
	}
	// The nftables rule is enough without the tc filter.
	sh(t, "nsenter", inCard("tc", "qdisc", "del", "dev", "eth0", "ingress")...)
	get(t, c, "/blob", 1<<20)
	if n := cardReceives(); n != 0 {
		t.Errorf("kernel IP code saw %d packets from the card without the tc filter, want 0", n)
	}
	// Remove the rule too, to prove the checks above are able to fail.
	sh(t, "nsenter", inCard("nft", "flush", "ruleset")...)
	get(t, c, "/blob", 1<<20)
	if cardReceives() == 0 {
		t.Error("counter stayed at 0 without the filter and the rule, so the checks prove nothing")
	}

	// The server stops if the interface goes down, since it can't bring it up.
	sh(t, "nsenter", inCard("ip", "link", "set", "eth0", "down")...)
	time.AfterFunc(5*time.Second, func() { srv.Process.Kill() })
	srv.Wait()
	if !srv.ProcessState.Exited() {
		t.Error("the server didn't stop when the interface went down")
	}
}

func vethServer(t *testing.T) {
	f, mac, err := OpenPacket("eth0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen(f, mac, serverIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("\nready\n")
	t.Fatal(serve(l))
}

// inReceives is how many packets the kernel's IP code has seen, according to
// one network namespace's /proc/net/snmp.
func inReceives(t *testing.T, snmp string) int {
	t.Helper()
	var ip []string
	for _, l := range strings.Split(snmp, "\n") {
		if strings.HasPrefix(l, "Ip:") {
			ip = strings.Fields(l)
		}
	}
	if len(ip) < 4 {
		t.Fatalf("unexpected /proc/net/snmp:\n%s", snmp)
	}
	n, err := strconv.Atoi(ip[3])
	if err != nil {
		t.Fatal(err)
	}
	return n
}
