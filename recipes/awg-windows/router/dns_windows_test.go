package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

func dnsQuestion(name string) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 4567, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	q, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return q
}

func dnsAnswer(q []byte) []byte { a := bytes.Clone(q); a[2] |= 128; return a }

func TestDNSFallback(t *testing.T) {
	q := dnsQuestion("example.com.")
	p := newDNSProxy(0)
	defer p.transport.CloseIdleConnections()
	calls := 0
	p.doh = func(context.Context, []byte) ([]byte, error) { bad := dnsAnswer(q); bad[0]++; return bad, nil }
	p.dot = func(ctx context.Context, b []byte) ([]byte, error) { calls++; return dnsAnswer(b), nil }
	if !bytes.Equal(p.resolve(context.Background(), q, true), dnsAnswer(q)) || calls != 1 {
		t.Fatal("invalid ID did not trigger fallback")
	}
	p.doh = func(context.Context, []byte) ([]byte, error) { return dnsAnswer(dnsQuestion("example.org.")), nil }
	p.dot = func(context.Context, []byte) ([]byte, error) { return nil, io.EOF }
	a := p.resolve(context.Background(), q, false)
	if len(a) < 12 || a[3]&15 != 2 || !bytes.Equal(a[:2], q[:2]) {
		t.Fatal("expected SERVFAIL")
	}
	if p.resolve(context.Background(), q[:10], true) != nil {
		t.Fatal("short query accepted")
	}
	p.doh = func(context.Context, []byte) ([]byte, error) { return append(dnsAnswer(q), make([]byte, 600)...), nil }
	a = p.resolve(context.Background(), q, true)
	if len(a) > 512 || a[2]&2 == 0 {
		t.Fatal("missing UDP truncation")
	}
}

func TestDNSRouting(t *testing.T) {
	r, f := mockRouter(t)
	if !r.replace(bufio.NewReader(strings.NewReader("7\n8.8.4.4/32\n\n"))) {
		t.Fatal("routes")
	}
	r.dial = func(context.Context, uint32, string, netip.AddrPort) (net.Conn, error) {
		t.Error("direct DNS leak")
		return nil, io.EOF
	}
	if !r.startDNS(46) {
		t.Fatal("start proxy")
	}
	r.dns.proxy.doh = func(ctx context.Context, q []byte) ([]byte, error) { return dnsAnswer(q), nil }
	q := dnsQuestion("example.com.")
	pkt := append(datagram(2)[:28], q...)
	copy(pkt[16:20], []byte{8, 8, 4, 4})
	binary.BigEndian.PutUint16(pkt[22:], 53)
	binary.BigEndian.PutUint16(pkt[24:], uint16(len(q)+8))
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:], ^checksum.Checksum(pkt[:20], 0))
	f.input <- pkt
	tls := bytes.Clone(pkt)
	binary.BigEndian.PutUint16(tls[22:], 443)
	f.input <- tls
	b := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	if n, e := r.Read(b, sizes, 0); n != 1 || e != nil || !bytes.Equal(b[0][:sizes[0]], tls) {
		t.Fatal("upstream escaped tunnel")
	}
	select {
	case a := <-f.output:
		if !bytes.Equal(a[28:], dnsAnswer(q)) {
			t.Fatal("wrong UDP reply")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UDP timeout")
	}
}

func TestDNSLive(t *testing.T) {
	idx, e := strconv.ParseUint(os.Getenv("AWG_DNS_TEST_INDEX"), 10, 32)
	if e != nil || idx == 0 {
		t.Skip("requires connected AWG")
	}
	nic, e := net.InterfaceByIndex(int(idx))
	if e != nil || nic.Name != "AmneziaPortable" || nic.Flags&net.FlagUp == 0 {
		t.Fatal("missing AWG")
	}

	for _, mode := range []string{"DoH", "DoT"} {
		p := newDNSProxy(uint32(idx))
		defer p.transport.CloseIdleConnections()
		if mode == "DoT" {
			p.doh = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("forced failure") }
		} else {
			p.dot = func(context.Context, []byte) ([]byte, error) { t.Fatal("DoH failed"); return nil, io.EOF }
		}
		for _, h := range []string{"example.org.", "example.net.", "example.com.", "dnssec-failed.org."} {
			q := dnsQuestion(h)
			a := p.resolve(context.Background(), q, false)
			var m dnsmessage.Message
			if m.Unpack(a) != nil || m.ID != 4567 || !m.Response || (h == "dnssec-failed.org." && m.RCode != 2) || (h != "dnssec-failed.org." && (m.RCode != 0 || len(m.Answers) == 0)) {
				t.Fatalf("%s %s: %v", mode, h, m.RCode)
			}
		}

	}
}

func TestDNSTCP(t *testing.T) {
	r, f := mockRouter(t)
	if !r.startDNS(46) {
		t.Fatal("init")
	}
	r.dns.proxy.doh = func(ctx context.Context, q []byte) ([]byte, error) { return dnsAnswer(q), nil }
	exerciseTCP(t, r.dns, f, [4]byte{100, 64, 0, 1}, 53, func(c net.Conn) {
		for _, name := range []string{"example.com.", "example.org."} {
			q := dnsQuestion(name)
			if err := writeDNS(c, q); err != nil {
				t.Fatal(err)
			}
			a, err := readDNS(c)
			if err != nil || !bytes.Equal(a, dnsAnswer(q)) {
				t.Fatal("TCP DNS", err)
			}
		}
	})
}

func TestDNSLegacy(t *testing.T) {
	r, f := mockRouter(t)
	if r.startDNS(0) {
		t.Fatal("unbound DNS")
	}
	pkt := datagram(2)
	copy(pkt[16:], []byte{8, 8, 4, 4})
	binary.BigEndian.PutUint16(pkt[22:], 53)
	f.input <- pkt
	b := [][]byte{make([]byte, 1500)}
	if n, e := r.Read(b, []int{0}, 0); n != 1 || e != nil || !bytes.Equal(b[0][:len(pkt)], pkt) {
		t.Fatal("legacy path changed")
	}
	if classifyDNS(pkt) != localDNS {
		t.Fatal("protected resolver")
	}
	pkt[6] = 32
	if classifyDNS(pkt) != dropDNS {
		t.Fatal("fragment bypass")
	}
}
