/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	iocIn                                = 0x80000000
	iocVendor                            = 0x18000000
	sioQueryWfpConnectionRedirectRecords = iocIn | iocVendor | 220
	sioQueryWfpConnectionRedirectContext = iocIn | iocVendor | 221
	sioSetWfpConnectionRedirectRecords   = iocIn | iocVendor | 222
	ipUnicastIf                          = 31
	ipv6UnicastIf                        = 31
)

type redirectContextV4 struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte

	InterfaceLUID uint64
	ProxyPID      uint32
	ProxyPort     uint16
	Reserved      uint16
}

type redirectContextV6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32

	InterfaceLUID uint64
	ProxyPID      uint32
	ProxyPort     uint16
	Reserved      uint16
}

type proxyDestination struct {
	network       string
	address       string
	interfaceLUID winipcfg.LUID
}

type LocalProxy struct {
	listeners []net.Listener
	port      uint16
	pid       uint32
	acceptWG  sync.WaitGroup
	connWG    sync.WaitGroup
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
}

func NewLocalProxy() (*LocalProxy, error) {
	v4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	v4addr, ok := v4.Addr().(*net.TCPAddr)
	if !ok || v4addr.Port <= 0 || v4addr.Port > 65535 {
		v4.Close()
		return nil, fmt.Errorf("invalid split-tunnel proxy listener address %v", v4.Addr())
	}

	listeners := []net.Listener{v4}
	if v6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", v4addr.Port)); err == nil {
		listeners = append(listeners, v6)
	}

	proxy := &LocalProxy{
		listeners: listeners,
		port:      uint16(v4addr.Port),
		pid:       uint32(os.Getpid()),
		conns:     make(map[net.Conn]struct{}),
	}
	for _, listener := range listeners {
		proxy.acceptWG.Add(1)
		go proxy.serve(listener)
	}
	return proxy, nil
}

func (p *LocalProxy) Close() error {
	if p == nil {
		return nil
	}
	var firstErr error
	for _, listener := range p.listeners {
		if listener == nil {
			continue
		}
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	p.acceptWG.Wait()
	p.closeActiveConns()
	p.connWG.Wait()
	p.listeners = nil
	return firstErr
}

func (p *LocalProxy) PID() uint32 {
	if p == nil {
		return 0
	}
	return p.pid
}

func (p *LocalProxy) Port() uint16 {
	if p == nil {
		return 0
	}
	return p.port
}

func (p *LocalProxy) ActiveConnections() uint32 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return uint32(len(p.conns))
}

func (p *LocalProxy) BytesClientToTarget() uint64 {
	if p == nil {
		return 0
	}
	return p.txBytes.Load()
}

func (p *LocalProxy) BytesTargetToClient() uint64 {
	if p == nil {
		return 0
	}
	return p.rxBytes.Load()
}

func (p *LocalProxy) serve(listener net.Listener) {
	defer p.acceptWG.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("Split-tunnel proxy accept failed: %v", err)
			return
		}
		p.trackConn(conn)
		p.connWG.Add(1)
		go p.handleConn(conn)
	}
}

func (p *LocalProxy) handleConn(clientConn net.Conn) {
	defer p.connWG.Done()
	defer p.untrackConn(clientConn)
	defer clientConn.Close()

	tcpConn, ok := clientConn.(*net.TCPConn)
	if !ok {
		return
	}
	redirectRecords, destination, err := queryRedirectState(tcpConn)
	if err != nil {
		log.Printf("Split-tunnel proxy redirect query failed: %v", err)
		return
	}
	if err := p.validateDestination(destination); err != nil {
		log.Printf("Split-tunnel proxy rejected redirect destination: %v", err)
		return
	}

	serverConn, err := dialOriginalDestination(destination, redirectRecords)
	if err != nil {
		log.Printf("Split-tunnel proxy outbound connect failed: %v", err)
		return
	}
	defer serverConn.Close()

	copyDone := make(chan struct{}, 2)
	go proxyCopy(serverConn, tcpConn, copyDone, &p.txBytes)
	go proxyCopy(tcpConn, serverConn, copyDone, &p.rxBytes)
	<-copyDone
	_ = serverConn.SetDeadline(time.Now())
	_ = tcpConn.SetDeadline(time.Now())
	<-copyDone
}

func proxyCopy(dst net.Conn, src net.Conn, done chan<- struct{}, counter *atomic.Uint64) {
	n, _ := io.Copy(dst, src)
	if counter != nil && n > 0 {
		counter.Add(uint64(n))
	}
	if tcp, ok := dst.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	done <- struct{}{}
}

func (p *LocalProxy) trackConn(conn net.Conn) {
	if p == nil || conn == nil {
		return
	}
	p.mu.Lock()
	p.conns[conn] = struct{}{}
	p.mu.Unlock()
}

func (p *LocalProxy) untrackConn(conn net.Conn) {
	if p == nil || conn == nil {
		return
	}
	p.mu.Lock()
	delete(p.conns, conn)
	p.mu.Unlock()
}

func (p *LocalProxy) closeActiveConns() {
	if p == nil {
		return
	}
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.conns))
	for conn := range p.conns {
		conns = append(conns, conn)
	}
	p.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func queryRedirectState(conn *net.TCPConn) ([]byte, *proxyDestination, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, nil, err
	}

	var records []byte
	var destination *proxyDestination
	var controlErr error

	err = raw.Control(func(fd uintptr) {
		records, controlErr = queryRedirectRecords(windows.Handle(fd))
		if controlErr != nil {
			return
		}
		destination, controlErr = queryRedirectContext(windows.Handle(fd))
	})
	if err != nil {
		return nil, nil, err
	}
	if controlErr != nil {
		return nil, nil, controlErr
	}
	return records, destination, nil
}

func queryRedirectRecords(fd windows.Handle) ([]byte, error) {
	buf := make([]byte, 4096)
	var returned uint32
	err := windows.WSAIoctl(fd, sioQueryWfpConnectionRedirectRecords, nil, 0, &buf[0], uint32(len(buf)), &returned, nil, 0)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:returned]...), nil
}

func queryRedirectContext(fd windows.Handle) (*proxyDestination, error) {
	buf := make([]byte, 128)
	var returned uint32
	err := windows.WSAIoctl(fd, sioQueryWfpConnectionRedirectContext, nil, 0, &buf[0], uint32(len(buf)), &returned, nil, 0)
	if err != nil {
		return nil, err
	}
	return parseRedirectContext(buf[:returned])
}

func dialOriginalDestination(destination *proxyDestination, redirectRecords []byte) (*net.TCPConn, error) {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var controlErr error
			err := c.Control(func(fd uintptr) {
				handle := windows.Handle(fd)
				controlErr = bindSocketToInterface(handle, destination)
				if controlErr != nil {
					return
				}
				if len(redirectRecords) == 0 {
					return
				}
				var returned uint32
				controlErr = windows.WSAIoctl(handle, sioSetWfpConnectionRedirectRecords, &redirectRecords[0], uint32(len(redirectRecords)), nil, 0, &returned, nil, 0)
			})
			if err != nil {
				return err
			}
			return controlErr
		},
	}
	conn, err := dialer.DialContext(context.Background(), destination.network, destination.address)
	if err != nil {
		return nil, err
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("unexpected proxy outbound connection type %T", conn)
	}
	return tcpConn, nil
}

func bindSocketToInterface(fd windows.Handle, destination *proxyDestination) error {
	if destination == nil || destination.interfaceLUID == 0 {
		return nil
	}
	host, _, err := net.SplitHostPort(destination.address)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	family := winipcfg.AddressFamily(windows.AF_INET)
	if destination.network == "tcp6" {
		family = winipcfg.AddressFamily(windows.AF_INET6)
	}
	ipif, err := destination.interfaceLUID.IPInterface(family)
	if err != nil {
		return err
	}
	index := int(ipif.InterfaceIndex)
	if family == winipcfg.AddressFamily(windows.AF_INET6) {
		return windows.SetsockoptInt(fd, windows.IPPROTO_IPV6, ipv6UnicastIf, index)
	}
	return windows.SetsockoptInt(fd, windows.IPPROTO_IP, ipUnicastIf, int(htonl(uint32(index))))
}

func ntohs(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func htonl(v uint32) uint32 {
	return (v&0x000000ff)<<24 | (v&0x0000ff00)<<8 | (v&0x00ff0000)>>8 | (v&0xff000000)>>24
}

func parseRedirectContext(buf []byte) (*proxyDestination, error) {
	if len(buf) < 2 {
		return nil, fmt.Errorf("split-tunnel redirect context is too small")
	}
	family := binary.LittleEndian.Uint16(buf[:2])
	switch family {
	case windows.AF_INET:
		if len(buf) < int(unsafe.Sizeof(redirectContextV4{})) {
			return nil, fmt.Errorf("split-tunnel IPv4 redirect context is too small")
		}
		ctx := (*redirectContextV4)(unsafe.Pointer(&buf[0]))
		return &proxyDestination{
			network:       "tcp4",
			address:       net.JoinHostPort(net.IP(ctx.Addr[:]).String(), fmt.Sprintf("%d", ntohs(ctx.Port))),
			interfaceLUID: winipcfg.LUID(ctx.InterfaceLUID),
		}, nil
	case windows.AF_INET6:
		if len(buf) < int(unsafe.Sizeof(redirectContextV6{})) {
			return nil, fmt.Errorf("split-tunnel IPv6 redirect context is too small")
		}
		ctx := (*redirectContextV6)(unsafe.Pointer(&buf[0]))
		return &proxyDestination{
			network:       "tcp6",
			address:       net.JoinHostPort(net.IP(ctx.Addr[:]).String(), fmt.Sprintf("%d", ntohs(ctx.Port))),
			interfaceLUID: winipcfg.LUID(ctx.InterfaceLUID),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported split-tunnel redirect context family %d", family)
	}
}

func (p *LocalProxy) validateDestination(destination *proxyDestination) error {
	if destination == nil {
		return fmt.Errorf("missing split-tunnel redirect destination")
	}
	host, port, err := net.SplitHostPort(destination.address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if !ip.IsLoopback() {
		return nil
	}
	if port == fmt.Sprintf("%d", p.port) {
		return fmt.Errorf("loopback redirect points back to proxy listener %s", destination.address)
	}
	return fmt.Errorf("unexpected loopback redirect destination %s", destination.address)
}
