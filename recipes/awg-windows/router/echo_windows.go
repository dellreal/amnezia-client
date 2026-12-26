package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")
var openICMP = ipHelper.NewProc("IcmpCreateFile")
var closeICMP = ipHelper.NewProc("IcmpCloseHandle")
var sendEcho = ipHelper.NewProc("IcmpSendEcho2Ex")

func (p *directPath) echo(raw []byte) {
	if len(raw) < 28 || raw[0] != 0x45 || raw[20] != 8 || raw[21] != 0 || binary.BigEndian.Uint16(raw[6:])&0x3fff != 0 || int(binary.BigEndian.Uint16(raw[2:])) != len(raw) || checksum.Checksum(raw[20:], 0) != 0xffff {
		return
	}
	select {
	case p.gate <- struct{}{}:
	default:
		return
	}
	b := bytes.Clone(raw)
	go func() {
		defer func() { <-p.gate }()
		iface, err := net.InterfaceByIndex(int(p.index))
		if err != nil {
			return
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return
		}
		var source uint32
		for _, address := range addrs {
			if n, ok := address.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
				source = binary.LittleEndian.Uint32(n.IP.To4())
				break
			}
		}
		if source == 0 || p.ctx.Err() != nil {
			return
		}
		p.sendPing(source, b)
	}()
}

func (p *directPath) sendPing(source uint32, b []byte) {
	handle, _, _ := openICMP.Call()
	if handle == ^uintptr(0) || handle == 0 {
		return
	}
	defer closeICMP.Call(handle)
	response := make([]byte, len(b)+128)
	var opt [16]byte
	opt[0] = b[8]
	var payload *byte
	if len(b) > 28 {
		payload = &b[28]
	}
	count, _, _ := sendEcho.Call(handle, 0, 0, 0, uintptr(source), uintptr(binary.LittleEndian.Uint32(b[16:])), uintptr(unsafe.Pointer(payload)), uintptr(len(b)-28), uintptr(unsafe.Pointer(&opt[0])), uintptr(unsafe.Pointer(&response[0])), uintptr(len(response)), 3000)
	if count == 0 || binary.LittleEndian.Uint32(response[4:]) != 0 || !bytes.Equal(response[:4], b[16:20]) {
		return
	}
	copy(b[16:20], b[12:16])
	copy(b[12:16], response[:4])
	b[8] = response[24]
	if b[8] == 0 {
		b[8] = 64
	}
	b[20] = 0
	clear(b[22:24])
	clear(b[10:12])
	binary.BigEndian.PutUint16(b[22:], ^checksum.Checksum(b[20:], 0))
	binary.BigEndian.PutUint16(b[10:], ^checksum.Checksum(b[:20], 0))
	p.reply(b)
}
