package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type interval struct{ lo, hi uint32 }
type directPath struct {
	proxy  *dnsProxy
	input  sync.RWMutex
	index  uint32
	ranges []interval
	ctx    context.Context
	cancel context.CancelFunc
	link   *channel.Endpoint
	stack  *stack.Stack
	parent *internalRouter
	gate   chan struct{}
}
type internalRouter struct {
	dns *directPath
	tun.Device
	active atomic.Pointer[directPath]
	update sync.Mutex
	write  sync.Mutex
	closed bool
	dial   func(context.Context, uint32, string, netip.AddrPort) (net.Conn, error)
}

func newInternalRouter(d tun.Device) *internalRouter {
	return &internalRouter{Device: d, dial: directDial}
}

func directDial(ctx context.Context, index uint32, network string, target netip.AddrPort) (net.Conn, error) {
	if index == 0 || !target.Addr().Is4() {
		return nil, errors.New("no IPv4 egress")
	}
	d := net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		err := c.Control(func(fd uintptr) {
			bindErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(index)))
		})
		if err != nil {
			return err
		}
		return bindErr
	}}
	return d.DialContext(ctx, network, target.String())
}

type bufferedPipe struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedPipe) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (r *internalRouter) serve(c net.Conn, next func(net.Conn)) {
	rd := bufio.NewReader(c)
	b, err := rd.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if b[0] != 'r' {
		next(&bufferedPipe{c, rd})
		return
	}
	defer c.Close()
	line, err := rd.ReadSlice('\n')
	if err == nil && string(line) == "routes=1\n" && r.replace(rd) {
		io.WriteString(c, "errno=0\n\n")
	} else {
		io.WriteString(c, "errno=22\n\n")
	}
}

func (r *internalRouter) replace(rd *bufio.Reader) bool {
	s := bufio.NewScanner(io.LimitReader(rd, 8<<20))
	if !s.Scan() {
		return false
	}
	idx, e := strconv.ParseUint(s.Text(), 10, 32)
	if e != nil {
		return false
	}
	var ranges []interval
	for {
		if !s.Scan() {
			return false
		}
		if s.Text() == "" {
			break
		}
		if len(ranges) >= 200000 {
			return false
		}
		text := s.Text()
		if !strings.Contains(text, "/") {
			text += "/32"
		}
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() || !p.Addr().IsGlobalUnicast() {
			return false
		}
		a := p.Addr().As4()
		lo := binary.BigEndian.Uint32(a[:])
		ranges = append(ranges, interval{lo, lo | (0xffffffff >> p.Bits())})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].lo < ranges[j].lo })
	compact := ranges[:0]
	for _, v := range ranges {
		if n := len(compact); n > 0 && uint64(compact[n-1].hi)+1 >= uint64(v.lo) {
			compact[n-1].hi = max(compact[n-1].hi, v.hi)
		} else {
			compact = append(compact, v)
		}
	}
	r.update.Lock()
	defer r.update.Unlock()
	if r.closed {
		return false
	}
	old := r.active.Load()
	if old != nil && old.index == uint32(idx) && slices.Equal(old.ranges, compact) {
		return true
	}
	var path *directPath
	if len(compact) > 0 {
		mtu, err := r.MTU()
		if err != nil || mtu < 576 || mtu > 65535 {
			mtu = 1280
		}
		path = &directPath{index: uint32(idx), ranges: compact, parent: r, gate: make(chan struct{}, 2048)}
		if !path.start(uint32(mtu)) {
			return false
		}
	}
	r.active.Store(path)
	if old != nil {
		old.stop()
	}
	return true
}

func (p *directPath) contains(addr uint32) bool {
	i := sort.Search(len(p.ranges), func(i int) bool { return p.ranges[i].hi >= addr })
	return i < len(p.ranges) && p.ranges[i].lo <= addr
}

func (r *internalRouter) Read(b [][]byte, sizes []int, off int) (int, error) {
	for {
		n, err := r.Device.Read(b, sizes, off)
		p := r.active.Load()
		if (p == nil && r.dns == nil) || n == 0 {
			return n, err
		}
		kept := 0
		for i := 0; i < n; i++ {
			raw := b[i][off : off+sizes[i]]
			route := normalRoute
			if r.dns != nil {
				route = classifyDNS(raw)
			}
			if route == localDNS {
				r.dns.inject(raw)
				continue
			}
			if route == dropDNS {
				continue
			}
			if route == normalRoute && p != nil && len(raw) >= 20 && raw[0]>>4 == 4 && p.contains(binary.BigEndian.Uint32(raw[16:20])) {
				if p.index != 0 {
					p.inject(raw)
				}
				continue
			}
			if i != kept {
				copy(b[kept][off:], raw)
				sizes[kept] = len(raw)
			}
			kept++
		}
		if kept != 0 || err != nil {
			return kept, err
		}
	}
}

func (r *internalRouter) Write(b [][]byte, off int) (int, error) {
	r.write.Lock()
	defer r.write.Unlock()
	if r.closed {
		return 0, net.ErrClosed
	}
	return r.Device.Write(b, off)
}

func (r *internalRouter) Close() error {
	r.update.Lock()
	defer r.update.Unlock()
	if r.closed {
		return nil
	}
	r.write.Lock()
	r.closed = true
	r.write.Unlock()
	if p := r.active.Swap(nil); p != nil {
		p.stop()
	}
	if r.dns != nil {
		r.dns.stop()
		r.dns.proxy.transport.CloseIdleConnections()
	}
	return r.Device.Close()
}

func (p *directPath) inject(raw []byte) {
	p.input.RLock()
	defer p.input.RUnlock()
	if p.ctx.Err() != nil {
		return
	}
	if raw[9] == 1 {
		p.echo(raw)
		return
	}
	if raw[9] != 6 && raw[9] != 17 {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(raw))})
	p.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func (p *directPath) reply(b []byte) {
	r := p.parent
	r.write.Lock()
	defer r.write.Unlock()
	if !r.closed && (r.active.Load() == p || r.dns == p) {
		r.Device.Write([][]byte{b}, 0)
	}
}

func (p *directPath) start(mtu uint32) bool {
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.link = channel.New(1024, mtu, "")
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	p.stack = s
	if s.CreateNIC(1, p.link) != nil || s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil {
		p.stop()
		return false
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	tf := tcp.NewForwarder(s, 0, 512, p.forwardTCP)
	uf := udp.NewForwarder(s, p.forwardUDP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	go func() {
		for {
			pkt := p.link.ReadContext(p.ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			p.reply(v.AsSlice())
			v.Release()
		}
	}()
	return true
}

func (p *directPath) stop() {
	p.input.Lock()
	defer p.input.Unlock()
	p.cancel()
	p.stack.Close()
	p.link.Close()
	go p.stack.Wait()
}

func (p *directPath) open(id stack.TransportEndpointID, network string) (net.Conn, error) {
	a := id.LocalAddress.As4()
	if !p.contains(binary.BigEndian.Uint32(a[:])) || p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	return p.parent.dial(p.ctx, p.index, network, netip.AddrPortFrom(netip.AddrFrom4(a), id.LocalPort))
}

func (p *directPath) forwardTCP(req *tcp.ForwarderRequest) {
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	default:
		req.Complete(true)
		return
	}
	if p.proxy != nil {
		var q waiter.Queue
		ep, e := req.CreateEndpoint(&q)
		req.Complete(e != nil)
		if e == nil {
			local := gonet.NewTCPConn(&q, ep)
			defer local.Close()
			p.serveDNS(local, false)
		}
		return
	}
	remote, err := p.open(req.ID(), "tcp4")
	if err != nil {
		req.Complete(true)
		return
	}
	defer remote.Close()
	var q waiter.Queue
	ep, e := req.CreateEndpoint(&q)
	req.Complete(e != nil)
	if e != nil {
		return
	}
	local := gonet.NewTCPConn(&q, ep)
	defer local.Close()
	cancel := context.AfterFunc(p.ctx, func() { remote.Close(); local.Close() })
	defer cancel()
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if h, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			h.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pump(remote, local)
	go pump(local, remote)
	<-done
	select {
	case <-done:
	case <-p.ctx.Done():
	case <-time.After(2 * time.Minute):
	}
}

func (p *directPath) forwardUDP(req *udp.ForwarderRequest) {
	var q waiter.Queue
	ep, e := req.CreateEndpoint(&q)
	if e != nil {
		return
	}
	id := req.ID()
	select {
	case p.gate <- struct{}{}:
	default:
		ep.Close()
		return
	}
	go func() {
		defer func() { <-p.gate }()
		local := gonet.NewUDPConn(&q, ep)
		defer local.Close()
		if p.proxy != nil {
			p.serveDNS(local, true)
			return
		}
		remote, err := p.open(id, "udp4")
		if err != nil {
			return
		}
		defer remote.Close()
		cancel := context.AfterFunc(p.ctx, func() { remote.Close(); local.Close() })
		defer cancel()
		pump := func(dst, src net.Conn) {
			buf := make([]byte, 65535)
			for {
				deadline := time.Now().Add(2 * time.Minute)
				local.SetReadDeadline(deadline)
				remote.SetReadDeadline(deadline)
				n, err := src.Read(buf)
				if err != nil {
					break
				}
				if _, err := dst.Write(buf[:n]); err != nil {
					break
				}
			}
			dst.Close()
		}
		go pump(local, remote)
		pump(remote, local)
	}()
}
