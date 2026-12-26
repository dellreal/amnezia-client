package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDevice struct {
	tun.Device
	input  chan []byte
	output chan []byte
}

func (f *fakeDevice) BatchSize() int    { return 1 }
func (f *fakeDevice) MTU() (int, error) { return 1400, nil }
func (f *fakeDevice) Read(b [][]byte, s []int, off int) (int, error) {
	p, ok := <-f.input
	if !ok {
		return 0, io.EOF
	}
	s[0] = copy(b[0][off:], p)
	return 1, nil
}

func (f *fakeDevice) Write(b [][]byte, off int) (int, error) {
	f.output <- bytes.Clone(b[0][off:])
	return 1, nil
}

func (f *fakeDevice) Close() error { close(f.input); return nil }
func mockRouter(t *testing.T) (*internalRouter, *fakeDevice) {
	f := &fakeDevice{input: make(chan []byte, 8), output: make(chan []byte, 64)}
	r := newInternalRouter(f)
	t.Cleanup(func() { r.Close() })
	return r, f
}

func TestPolicy(t *testing.T) {
	r, _ := mockRouter(t)
	apply := func(s string) bool { return r.replace(bufio.NewReader(strings.NewReader(s))) }
	if !apply("7\n192.0.2.0/25\n192.0.2.128/25\n192.0.2.1/32\n\n") {
		t.Fatal("policy rejected")
	}
	old := r.active.Load()
	for _, s := range []string{"7\n0.0.0.0/0\n\n", "7\n192.0.2.0/24\n", "7\n::/0\n\n", "7\ninvalid\n\n"} {
		if apply(s) || r.active.Load() != old {
			t.Fatal("non-atomic update")
		}
	}
	if !old.contains(0xc0000200) || !old.contains(0xc00002ff) || old.contains(0xc0000300) {
		t.Fatal("boundary")
	}
	if !apply("7\n192.0.2.0/24\n\n") || r.active.Load() != old {
		t.Fatal("unchanged policy reset flows")
	}
	if !apply("8\n192.0.2.0/24\n\n") || old.ctx.Err() == nil {
		t.Fatal("stale gateway")
	}
	if !apply("0\n\n") || r.active.Load() != nil {
		t.Fatal("reset")
	}
}

func datagram(dst byte) []byte {
	p := make([]byte, 32)
	p[0] = 0x45
	p[8] = 64
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:], 32)
	copy(p[12:], []byte{10, 1, 1, 1, 192, 0, dst, 1})
	binary.BigEndian.PutUint16(p[10:], ^checksum.Checksum(p[:20], 0))
	binary.BigEndian.PutUint16(p[20:], 45678)
	binary.BigEndian.PutUint16(p[22:], 443)
	binary.BigEndian.PutUint16(p[24:], 12)
	copy(p[28:], "ping")
	return p
}

func TestWintunUDP(t *testing.T) {
	r, f := mockRouter(t)
	r.dial = func(ctx context.Context, idx uint32, network string, target netip.AddrPort) (net.Conn, error) {
		if idx != 7 || target.String() != "192.0.2.1:443" || network != "udp4" {
			t.Error("wrong destination")
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(b, buf); err == nil && string(buf) == "ping" {
				b.Write([]byte("pong"))
			}
		}()
		return a, nil
	}
	if !r.replace(bufio.NewReader(strings.NewReader("7\n192.0.2.0/24\n\n"))) {
		t.Fatal("init")
	}
	f.input <- datagram(2)
	f.input <- datagram(3)
	b := [][]byte{make([]byte, 2000)}
	n := []int{0}
	if _, err := r.Read(b, n, 16); err != nil || !bytes.Equal(b[0][16:16+n[0]], datagram(3)) {
		t.Fatal("VPN packet changed")
	}
	select {
	case got := <-f.output:
		if !bytes.HasSuffix(got, []byte("pong")) || header.IPv4(got).SourceAddress().String() != "192.0.2.1" {
			t.Fatal("response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no UDP response")
	}
}

func TestInternalTCP(t *testing.T) {
	r, f := mockRouter(t)
	r.dial = func(ctx context.Context, idx uint32, network string, target netip.AddrPort) (net.Conn, error) {
		if network != "tcp4" || target.String() != "192.0.2.1:443" || idx != 7 {
			return nil, io.ErrUnexpectedEOF
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}
	if !r.replace(bufio.NewReader(strings.NewReader("7\n192.0.2.0/24\n\n"))) {
		t.Fatal("policy")
	}
	exerciseTCP(t, r.active.Load(), f, [4]byte{192, 0, 2, 1}, 443, func(conn net.Conn) {
		payload := bytes.Repeat([]byte("router"), 4096)
		if _, e := conn.Write(payload); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, len(payload))
		if _, e := io.ReadFull(conn, got); e != nil || !bytes.Equal(payload, got) {
			t.Fatal("tcp mismatch", e)
		}
	})
}

func exerciseTCP(t *testing.T, path *directPath, f *fakeDevice, dst [4]byte, port uint16, check func(net.Conn)) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	link := channel.New(256, 1400, "")
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	defer s.Close()
	if e := s.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}
	addr := tcpip.AddrFrom4([4]byte{10, 1, 1, 1})
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	var pumps sync.WaitGroup
	defer func() { stop(); pumps.Wait() }()
	pumps.Go(func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			path.inject(view.AsSlice())
			view.Release()
		}
	})
	pumps.Go(func() {
		for {
			select {
			case b := <-f.output:
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				link.InjectInbound(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
			case <-ctx.Done():
				return
			}
		}
	})
	conn, e := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Port: port, Addr: tcpip.AddrFrom4(dst)}, ipv4.ProtocolNumber)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	check(conn)
}

func TestUAPI(t *testing.T) {
	r, _ := mockRouter(t)
	for _, line := range []string{"get=1\n\n", "set=1\n\n", "routes=1\n7\n192.0.2.0/24\n\n"} {
		a, b := net.Pipe()
		go r.serve(a, func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, len(line))
			io.ReadFull(c, buf)
			if string(buf) == line {
				io.WriteString(c, "errno=0\n\n")
			}
		})
		b.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(b, line); err != nil {
			t.Fatal(err)
		}
		reply, _ := io.ReadAll(b)
		b.Close()
		if string(reply) != "errno=0\n\n" {
			t.Fatal("bad response")
		}
	}
	if r.active.Load() == nil {
		t.Fatal("route missing")
	}
}

func TestSnapshot(t *testing.T) {
	if os.Getenv("AMNEZIA_LAB_STDIN") != "1" {
		t.Skip("requires a local route snapshot")
	}
	r, _ := mockRouter(t)
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	if !r.replace(bufio.NewReader(bytes.NewReader(raw))) {
		t.Fatal("snapshot rejected")
	}
	lines := strings.Fields(string(raw))
	policy := r.active.Load()
	var count uint64
	for _, text := range lines[1:] {
		p := netip.MustParsePrefix(text)
		a := p.Addr().As4()
		lo := binary.BigEndian.Uint32(a[:])
		hi := lo | (0xffffffff >> p.Bits())
		if !policy.contains(lo) || !policy.contains(hi) {
			t.Fatal("coverage mismatch")
		}
		count += uint64(hi) - uint64(lo) + 1
	}
	for _, x := range policy.ranges {
		count -= uint64(x.hi) - uint64(x.lo) + 1
	}
	if count != 0 {
		t.Fatal("coverage changed")
	}
	t.Log("disjoint prefixes", len(lines)-1, "intervals", len(policy.ranges))
}

func TestSocketSelection(t *testing.T) {
	text := os.Getenv("AMNEZIA_LAB_INTERFACE")
	if text == "" {
		t.Skip("requires physical adapter")
	}
	index, e := strconv.Atoi(text)
	if e != nil {
		t.Fatal(e)
	}
	iface, e := net.InterfaceByIndex(index)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := directDial(context.Background(), uint32(index), "udp4", netip.MustParseAddrPort("192.0.2.1:443"))
	if e != nil {
		t.Fatal("could not bind physical interface")
	}
	defer conn.Close()
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.Equal(conn.LocalAddr().(*net.UDPAddr).IP) {
			return
		}
	}
	t.Fatal("incorrect source interface")
}

func TestICMPLoopback(t *testing.T) {
	r, f := mockRouter(t)
	if !r.replace(bufio.NewReader(strings.NewReader("7\n192.0.2.0/24\n\n"))) {
		t.Fatal("policy")
	}
	b := datagram(2)
	b[9] = 1
	copy(b[16:20], []byte{127, 0, 0, 1})
	clear(b[20:28])
	b[20] = 8
	binary.BigEndian.PutUint16(b[22:], ^checksum.Checksum(b[20:], 0))
	r.active.Load().sendPing(0x0100007f, b)
	select {
	case got := <-f.output:
		if got[20] != 0 || checksum.Checksum(got[:20], 0) != 0xffff || checksum.Checksum(got[20:], 0) != 0xffff || string(got[28:]) != "ping" {
			t.Fatal("invalid echo reply")
		}
	case <-time.After(time.Second):
		t.Fatal("no echo reply")
	}
}

func TestNoGateway(t *testing.T) {
	r, f := mockRouter(t)
	if !r.replace(bufio.NewReader(strings.NewReader("0\n192.0.2.0/24\n\n"))) {
		t.Fatal("policy")
	}
	f.input <- datagram(2)
	f.input <- datagram(3)
	b := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	if _, err := r.Read(b, sizes, 0); err != nil || !bytes.Equal(b[0][:sizes[0]], datagram(3)) {
		t.Fatal("incorrect fallback")
	}
}
