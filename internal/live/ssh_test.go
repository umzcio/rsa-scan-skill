package live

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"rsascan/internal/finding"
)

func nameList(s string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(s)))
	return append(b, s...)
}

// kexInitPacket builds a binary packet holding a KEXINIT.
func kexInitPacket(kex, hostKeys string) []byte {
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...)
	payload = append(payload, nameList(kex)...)
	payload = append(payload, nameList(hostKeys)...)
	for i := 0; i < 8; i++ { // remaining name-lists, empty
		payload = append(payload, nameList("")...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	const pad = 4
	body := append([]byte{pad}, payload...)
	body = append(body, make([]byte, pad)...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// rawServer serves handler on 127.0.0.1:0 until the test ends.
func rawServer(t *testing.T, handler func(net.Conn)) Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				handler(c)
			}()
		}
	}()
	return Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Proto: "ssh"}
}

func sshServer(t *testing.T, kex, hostKeys string) Target {
	return rawServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-OpenSSH_9.9 test\r\n"))
		c.Write(kexInitPacket(kex, hostKeys))
		drain(c)
	})
}

// drain reads what the client sent before the handler closes the
// connection. Closing with unread data makes Windows send a reset, which
// discards data the client has not read yet.
func drain(c net.Conn) {
	buf := make([]byte, 256)
	c.Read(buf)
}

func TestProbeSSHPQ(t *testing.T) {
	tg := sshServer(t, "mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512")
	fs, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(skips) != 0 {
		t.Fatalf("skips = %+v", skips)
	}
	if len(fs) != 3 {
		t.Fatalf("findings = %+v", fs)
	}
	kex := byDetector(fs, "live.ssh.kex")
	if len(kex) != 1 {
		t.Fatalf("kex = %+v", kex)
	}
	if kex[0].Algorithm != "X25519MLKEM768" || kex[0].Use != "key-exchange" || kex[0].Attrs["pq"] != "" {
		t.Errorf("kex = %+v", kex)
	}
	if kex[0].Surface != "live" || kex[0].Path != tg.Addr() || kex[0].Control != "you" {
		t.Errorf("kex common fields = %+v", kex[0])
	}
	if !strings.HasPrefix(kex[0].Attrs["banner"], "SSH-2.0-OpenSSH_9.9") || kex[0].Attrs["offered"] != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("attrs = %+v", kex[0].Attrs)
	}
	hk := byDetector(fs, "live.ssh.hostkey")
	if len(hk) != 2 {
		t.Fatalf("hostkeys = %+v", hk)
	}
	if hk[0].Algorithm != "EdDSA" || hk[0].Curve != "Ed25519" || hk[1].Algorithm != "RSA" || hk[1].Use != "signature" {
		t.Errorf("hostkeys = %+v", hk)
	}
	if hk[1].Attrs["offered"] != "ssh-ed25519,rsa-sha2-512" {
		t.Errorf("offered = %q", hk[1].Attrs["offered"])
	}
}

func TestProbeSSHSNTRUPAndRSADedupe(t *testing.T) {
	tg := sshServer(t, "sntrup761x25519-sha512@openssh.com", "ssh-rsa,rsa-sha2-256,rsa-sha2-512,ssh-dss,ssh-rsa-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,sk-foo@x")
	fs, _ := ProbeSSH(context.Background(), tg, opts(""))
	k := byDetector(fs, "live.ssh.kex")
	if len(k) != 1 || k[0].Algorithm != "SNTRUP761X25519" {
		t.Fatalf("kex = %+v", k)
	}
	hk := byDetector(fs, "live.ssh.hostkey")
	if len(hk) != 3 {
		t.Fatalf("hostkeys = %+v", hk)
	}
	if hk[0].Algorithm != "RSA" || hk[1].Algorithm != "DSA" || hk[2].Algorithm != "ECDSA" || hk[2].Curve != "P-384" {
		t.Errorf("hostkeys = %+v", hk)
	}
}

func TestProbeSSHClassical(t *testing.T) {
	tg := sshServer(t, "curve25519-sha256,ecdh-sha2-nistp256", "ssh-ed25519")
	fs, skips := ProbeSSH(context.Background(), tg, opts(""))
	kex := byDetector(fs, "live.ssh.kex")
	if len(skips) != 0 || len(kex) != 1 || kex[0].Algorithm != "X25519" || kex[0].Attrs["pq"] != "none" {
		t.Fatalf("kex = %+v skips = %+v", kex, skips)
	}
	if kex[0].Evidence != "kex: curve25519-sha256" {
		t.Errorf("evidence = %q", kex[0].Evidence)
	}
}

func TestProbeSSHEndlessBanner(t *testing.T) {
	tg := rawServer(t, func(c net.Conn) {
		for i := 0; i < 1000; i++ {
			if _, err := c.Write([]byte("hello there\r\n")); err != nil {
				return
			}
		}
	})
	start := time.Now()
	fs, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(fs) != 0 || len(skips) != 1 || skips[0].Reason != "malformed" || time.Since(start) > 2*time.Second {
		t.Fatalf("fs=%+v skips=%+v after %v", fs, skips, time.Since(start))
	}
}

func TestProbeSSHLongLine(t *testing.T) {
	tg := rawServer(t, func(c net.Conn) { c.Write([]byte(strings.Repeat("a", 300) + "\r\n")) })
	_, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(skips) != 1 || skips[0].Reason != "malformed" {
		t.Fatalf("skips = %+v", skips)
	}
}

func TestProbeSSHOversizePacket(t *testing.T) {
	tg := rawServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-evil\r\n"))
		c.Write([]byte{0x7f, 0xff, 0xff, 0xff})
		time.Sleep(500 * time.Millisecond)
	})
	fs, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(fs) != 0 || len(skips) != 1 || skips[0].Reason != "malformed" {
		t.Fatalf("fs=%+v skips=%+v", fs, skips)
	}
}

func TestProbeSSHNotKexInit(t *testing.T) {
	tg := rawServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-x\r\n"))
		c.Write([]byte{0, 0, 0, 24, 4, 21})
		c.Write(make([]byte, 22))
	})
	_, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(skips) != 1 || skips[0].Reason != "malformed" {
		t.Fatalf("skips = %+v", skips)
	}
}

func TestProbeSSHStallTimesOut(t *testing.T) {
	tg := rawServer(t, func(c net.Conn) { time.Sleep(3 * time.Second) })
	o := ProbeOptions{Timeout: 300 * time.Millisecond}
	start := time.Now()
	_, skips := ProbeSSH(context.Background(), tg, o)
	if len(skips) != 1 || skips[0].Reason != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("skips = %+v after %v", skips, time.Since(start))
	}
}

func TestProbeSSHRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, skips := ProbeSSH(context.Background(), Target{Host: "127.0.0.1", Port: port, Proto: "ssh"}, opts(""))
	if len(skips) != 1 || skips[0].Reason != "refused" {
		t.Fatalf("skips = %+v", skips)
	}
}

func TestLiveScanDedupes(t *testing.T) {
	var mu sync.Mutex
	conns := 0
	tg := rawServer(t, func(c net.Conn) {
		mu.Lock()
		conns++
		mu.Unlock()
		c.Write([]byte("SSH-2.0-x\r\n"))
		c.Write(kexInitPacket("curve25519-sha256", "ssh-ed25519"))
		drain(c)
	})
	fs, cov := Scan(context.Background(), []Target{tg, tg}, opts(""))
	mu.Lock()
	defer mu.Unlock()
	if conns != 1 || len(fs) != 2 || len(cov.TargetsOK) != 1 || cov.TargetsOK[0] != tg.Addr() {
		t.Fatalf("conns=%d fs=%+v cov=%+v", conns, fs, cov)
	}
	if cov.Skipped == nil {
		t.Error("Skipped must be non-nil")
	}
}

func TestLiveScanFailedTargetNotOK(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	fs, cov := Scan(context.Background(), []Target{{Host: "127.0.0.1", Port: port, Proto: "ssh"}}, opts(""))
	if len(fs) != 0 || len(cov.TargetsOK) != 0 || len(cov.Skipped) != 1 || cov.Skipped[0].Reason != finding.SkipReason("refused") {
		t.Fatalf("fs=%+v cov=%+v", fs, cov)
	}
}

func TestProbeSSHIdentString(t *testing.T) {
	gotCh := make(chan string, 1)
	tg := rawServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-x\r\n"))
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		gotCh <- string(buf[:n])
	})
	ProbeSSH(context.Background(), tg, ProbeOptions{Timeout: time.Second, ClientVersion: "1.2-rc 1"})
	got := <-gotCh
	if got != "SSH-2.0-rsa_scan_1.2rc1\r\n" {
		t.Errorf("ident = %q", got)
	}
}

func TestProbeSSHUnrecognizedAlgorithms(t *testing.T) {
	tg := sshServer(t, "weird-kex,ext-info-s", "sk-ssh-ed25519@openssh.com")
	fs, skips := ProbeSSH(context.Background(), tg, opts(""))
	if len(fs) != 0 || len(skips) != 2 {
		t.Fatalf("fs=%+v skips=%+v", fs, skips)
	}
	for _, s := range skips {
		if s.Reason != "not-detectable-v1" || s.Path != tg.Addr() {
			t.Errorf("skip = %+v", s)
		}
	}
	if !strings.Contains(skips[0].Detail, "weird-kex") || !strings.Contains(skips[1].Detail, "sk-ssh-ed25519") {
		t.Errorf("details = %q / %q", skips[0].Detail, skips[1].Detail)
	}
}

func TestProbeSSHAttrsSanitized(t *testing.T) {
	long := strings.Repeat("x", 600) + "," + strings.Repeat("y", 600)
	tg := rawServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-a\x1b[31mb\r\n"))
		c.Write(kexInitPacket("curve25519-sha256,"+long, "ssh-ed25519"))
		drain(c)
	})
	fs, _ := ProbeSSH(context.Background(), tg, opts(""))
	k := byDetector(fs, "live.ssh.kex")
	if len(k) != 1 {
		t.Fatalf("fs = %+v", fs)
	}
	if strings.ContainsAny(k[0].Attrs["banner"], "\x1b") || !strings.HasPrefix(k[0].Attrs["banner"], "SSH-2.0-a[31mb") {
		t.Errorf("banner = %q", k[0].Attrs["banner"])
	}
	if o := k[0].Attrs["offered"]; len(o) > 1024+len("…") || !strings.HasSuffix(o, "…") {
		t.Errorf("offered len %d", len(o))
	}
}

func TestReadKexInitMalformed(t *testing.T) {
	be := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	good := kexInitPacket("a", "b")
	cases := map[string][]byte{
		"padding over length": append(be(18), append([]byte{200, 20}, make([]byte, 16)...)...),
		"length under 18":     append(be(5), 1, 2, 3, 4, 5),
		"eof mid-packet":      good[:len(good)-3],
		"eof in header":       {0, 0},
		"name-list overruns":  nil,
		"truncated name-list": nil,
	}
	over := []byte{4, 20}
	over = append(over, make([]byte, 16)...)
	over = append(over, be(999)...)
	cases["name-list overruns"] = append(be(uint32(len(over)+4)), append(over, 0, 0, 0, 0)...)
	trunc := []byte{4, 20}
	trunc = append(trunc, make([]byte, 16)...)
	trunc = append(trunc, 0, 0)
	cases["truncated name-list"] = append(be(uint32(len(trunc)+4)), append(trunc, 0, 0, 0, 0)...)
	for name, b := range cases {
		if _, _, err := readKexInit(strings.NewReader(string(b))); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if k, h, err := readKexInit(strings.NewReader(string(good))); err != nil || len(k) != 1 || len(h) != 1 {
		t.Errorf("good packet: %v %v %v", k, h, err)
	}
}

func TestReadBanner(t *testing.T) {
	read := func(s string) (string, error) { return readBanner(bufio.NewReader(strings.NewReader(s))) }
	if _, err := read("SSH-1.5-old\r\n"); err == nil {
		t.Error("SSH-1.5 banner accepted")
	}
	if b, err := read("SSH-1.99-ok\n"); err != nil || b != "SSH-1.99-ok" {
		t.Errorf("1.99: %q %v", b, err)
	}
	pre := func(n int) string { return strings.Repeat("hi\r\n", n) + "SSH-2.0-x\r\n" }
	if _, err := read(pre(20)); err != nil {
		t.Errorf("20 pre-banner lines: %v", err)
	}
	if _, err := read(pre(21)); err == nil {
		t.Error("21 pre-banner lines accepted")
	}
}

func FuzzReadKexInit(f *testing.F) {
	f.Add(kexInitPacket("curve25519-sha256", "ssh-ed25519"))
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 18, 255, 20})
	f.Fuzz(func(t *testing.T, b []byte) {
		readKexInit(strings.NewReader(string(b)))
	})
}
