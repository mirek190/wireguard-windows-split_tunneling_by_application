/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"errors"
	"io"
	"log"
	"net"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/ringlogger"
	"golang.zx2c4.com/wireguard/windows/services"
)

type listener interface {
	Accept() (io.ReadWriteCloser, error)
	Close() error
}

const ServiceName = "WireGuardSplitTunnel"

func RunStandalone() error {
	proxy, err := NewLocalProxy()
	if err != nil {
		return err
	}
	defer proxy.Close()
	controller, err := NewDefaultController(proxy)
	if err != nil {
		return err
	}
	return RunWithStore(controller)
}

func RunWithStore(store PolicyStore) error {
	return RunWithStoreAndListener(store, Listen(PipePath))
}

func RunWithStoreAndListener(store PolicyStore, l listener) error {
	defer l.Close()
	server := NewServer(store)
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go func(conn io.ReadWriteCloser) {
			defer conn.Close()
			err := server.ServeConn(conn)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("Split-tunnel connection failed: %v", err)
			}
		}(conn)
	}
}

type windowsService struct{}

func (service *windowsService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}

	logFile, err := conf.LogFile(true)
	if err != nil {
		return services.DetermineErrorCode(err, services.ErrorRingloggerOpen)
	}
	if err = ringlogger.InitGlobalLogger(logFile, "SPT"); err != nil {
		return services.DetermineErrorCode(err, services.ErrorRingloggerOpen)
	}
	services.PrintStarting()

	proxy, err := NewLocalProxy()
	if err != nil {
		return services.DetermineErrorCode(err, services.ErrorWin32)
	}
	defer proxy.Close()
	controller, err := NewDefaultController(proxy)
	if err != nil {
		return services.DetermineErrorCode(err, services.ErrorLoadConfiguration)
	}
	listener := Listen(PipePath)
	done := make(chan error, 1)
	go func() {
		done <- RunWithStoreAndListener(controller, listener)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				listener.Close()
				err := <-done
				if err != nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("Split-tunnel service shutdown error: %v", err)
				}
				changes <- svc.Status{State: svc.StopPending}
				return false, windows.NO_ERROR
			case svc.Interrogate:
				changes <- c.CurrentStatus
			}
		case err := <-done:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("Split-tunnel service failed: %v", err)
				return services.DetermineErrorCode(err, services.ErrorWin32)
			}
			return false, windows.NO_ERROR
		}
	}
}

func Run() error {
	if isService, err := svc.IsWindowsService(); err == nil && isService {
		return svc.Run(ServiceName, &windowsService{})
	}
	return RunStandalone()
}
