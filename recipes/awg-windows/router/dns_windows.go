package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsExchange func(context.Context, []byte) ([]byte, error)
type dnsProxy struct {
	transport *http.Transport
	doh, dot  dnsExchange
}

func newServiceRouter(dev *tun.NativeTun, servers []net.IP) (*internalRouter, error) {
	r := newInternalRouter(dev)
	if len(servers) != 2 || servers[0].String() != "100.64.0.1" || servers[1].String() != "8.8.4.4" {
		return r, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(exe)
	if _, err = os.Stat(filepath.Join(dir, "secure-dns.enabled")); os.IsNotExist(err) {
		return r, nil
	} else if err != nil {
		return nil, err
	}
	if _, err = os.Stat(filepath.Join(dir, "internal-router.enabled")); err != nil {
		return nil, errors.New("secure DNS requires the internal router")
	}
	row, err := winipcfg.LUID(dev.LUID()).Interface()
	if err != nil {
		return nil, err
	}
	if !r.startDNS(row.InterfaceIndex) {
		return nil, errors.New("cannot start tunnel DNS")
	}
	return r, nil
}

func (r *internalRouter) startDNS(index uint32) bool {
	if index == 0 {
		return false
	}
	p := &directPath{parent: r, gate: make(chan struct{}, 128), proxy: newDNSProxy(index)}
	if !p.start(1280) {
		return false
	}
	r.dns = p
	return true
}

func newDNSProxy(index uint32) *dnsProxy {
	config := &tls.Config{ServerName: "dns.google", MinVersion: tls.VersionTLS12}
	dial := func(ctx context.Context, port uint16) (net.Conn, error) {
		return directDial(ctx, index, "tcp4", netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, 4, 4}), port))
	}
	tr := &http.Transport{TLSClientConfig: config, DisableCompression: true, MaxConnsPerHost: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 16384,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, 443) }}
	p := &dnsProxy{transport: tr}
	p.doh = func(ctx context.Context, q []byte) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://dns.google/dns-query", bytes.NewReader(bytes.Clone(q)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || typ != "application/dns-message" {
			return nil, errors.New("invalid DoH response")
		}
		return io.ReadAll(io.LimitReader(resp.Body, 65536))
	}
	p.dot = func(ctx context.Context, q []byte) ([]byte, error) {
		raw, err := dial(ctx, 853)
		if err != nil {
			return nil, err
		}
		defer raw.Close()
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		defer stop()
		c := tls.Client(raw, config)
		if err = c.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		if err = writeDNS(c, q); err != nil {
			return nil, err
		}
		return readDNS(c)
	}
	return p
}

func readDNS(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeDNS(w io.Writer, b []byte) error {
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	_, err := io.Copy(w, bytes.NewReader(append(frame, b...)))
	return err
}

func (p *dnsProxy) resolve(ctx context.Context, q []byte, udp bool) []byte {
	var m dnsmessage.Message
	if len(q) < 12 || len(q) > 65535 || m.Unpack(q) != nil || m.Response || m.OpCode != 0 || len(m.Questions) != 1 {
		return nil
	}
	limit := 512
	for _, rr := range m.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			limit = min(1232, max(512, int(rr.Header.Class)))
		}
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true, CheckingDisabled: m.CheckingDisabled, RCode: dnsmessage.RCodeServerFailure}, Questions: m.Questions}
	for _, exchange := range []dnsExchange{p.doh, p.dot} {
		if ctx.Err() != nil {
			return nil
		}
		attempt, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		a, err := exchange(attempt, q)
		cancel()
		var h dnsmessage.Parser
		head, e := h.Start(a)
		if err != nil || len(a) > 65535 || e != nil || !head.Response || head.Truncated || head.ID != m.ID || head.OpCode != m.OpCode || head.RCode == dnsmessage.RCodeRefused {
			continue
		}
		question, e := h.Question()
		if e != nil || question != m.Questions[0] || binary.BigEndian.Uint16(a[4:]) != 1 {
			continue
		}
		if !udp || len(a) <= limit {
			return a
		}
		reply.Truncated = true
		reply.RCode = head.RCode
		break
	}
	b, _ := reply.Pack()
	return b
}

func (p *directPath) serveDNS(c net.Conn, udp bool) {
	stop := context.AfterFunc(p.ctx, func() { c.Close() })
	defer stop()
	var buf []byte
	if udp {
		buf = make([]byte, 65535)
	}
	for {
		idle := 12 * time.Second
		if udp {
			idle = 500 * time.Millisecond
		}
		c.SetReadDeadline(time.Now().Add(idle))
		var q []byte
		var err error
		if udp {
			var n int
			n, err = c.Read(buf)
			q = buf[:n]
		} else {
			q, err = readDNS(c)
		}
		if err != nil {
			return
		}
		a := p.proxy.resolve(p.ctx, q, udp)
		if len(a) == 0 {
			return
		}
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if udp {
			_, err = c.Write(a)
		} else {
			err = writeDNS(c, a)
		}
		if err != nil {
			return
		}
	}
}

type dnsRoute uint8

const (
	normalRoute dnsRoute = iota
	localDNS
	tunnelDNS
	dropDNS
)

func classifyDNS(raw []byte) dnsRoute {
	if len(raw) < 20 || raw[0]>>4 != 4 || (raw[9] != 6 && raw[9] != 17) {
		return normalRoute
	}
	addr := [4]byte(raw[16:20])
	managed := addr == [4]byte{100, 64, 0, 1} || addr == [4]byte{8, 8, 4, 4} || addr == [4]byte{8, 8, 8, 8}
	off := int(raw[0]&15) * 4
	if off < 20 || len(raw) < off+4 {
		return dropDNS
	}
	if binary.BigEndian.Uint16(raw[6:])&0x3fff != 0 {
		if managed {
			return dropDNS
		}
		return normalRoute
	}
	port := binary.BigEndian.Uint16(raw[off+2:])
	if port == 53 {
		if managed {
			return localDNS
		}
		return tunnelDNS
	}
	if managed && (port == 443 || port == 853) {
		return tunnelDNS
	}
	return normalRoute
}
