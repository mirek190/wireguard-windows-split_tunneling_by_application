/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const DriverServiceName = "WireGuardSplitTunnelDriver"
const DriverSysName = "wgsplitdrv.sys"

func driverInfPath() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	exeDir := filepath.Dir(exePath)
	candidates := []string{
		filepath.Join(exeDir, "wgsplitdrv", "Release", "wgsplitdrv", "wgsplitdrv.inf"),
		filepath.Join(exeDir, "wgsplitdrv", "Release", "wgsplitdrv.inf"),
		filepath.Join(exeDir, "wgsplitdrv", "Debug", "wgsplitdrv", "wgsplitdrv.inf"),
		filepath.Join(exeDir, "wgsplitdrv", "Debug", "wgsplitdrv.inf"),
		filepath.Join(exeDir, "wgsplitdrv", "wgsplitdrv.inf"),
		filepath.Join(exeDir, "wgsplitdrv.inf"),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("unable to locate split-tunnel driver package")
}

func runPnPUtil(args ...string) error {
	cmd := exec.Command("pnputil.exe", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runPnPUtilOutput(args ...string) ([]byte, error) {
	cmd := exec.Command("pnputil.exe", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if stderr.Len() > 0 {
			return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil, err
	}
	if stderr.Len() > 0 {
		return nil, fmt.Errorf(strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func driverSysSourcePath() (string, error) {
	infPath, err := driverInfPath()
	if err != nil {
		return "", err
	}
	candidates := []string{
		filepath.Join(filepath.Dir(infPath), DriverSysName),
		filepath.Join(filepath.Dir(infPath), "wgsplitdrv", DriverSysName),
		filepath.Join(filepath.Dir(filepath.Dir(infPath)), "Release", "wgsplitdrv", DriverSysName),
		filepath.Join(filepath.Dir(filepath.Dir(infPath)), "Release", DriverSysName),
		filepath.Join(filepath.Dir(filepath.Dir(infPath)), "Debug", "wgsplitdrv", DriverSysName),
		filepath.Join(filepath.Dir(filepath.Dir(infPath)), "Debug", DriverSysName),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("unable to locate split-tunnel driver binary")
}

func installedDriverSysPath() string {
	return filepath.Join(os.Getenv("WINDIR"), "System32", "drivers", DriverSysName)
}

func findInstalledDriverPublishedName() (string, error) {
	output, err := runPnPUtilOutput("/enum-drivers")
	if err != nil {
		return "", err
	}
	var publishedName string
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Published Name:") {
			publishedName = strings.TrimSpace(strings.TrimPrefix(line, "Published Name:"))
			continue
		}
		if strings.HasPrefix(line, "Original Name:") {
			originalName := strings.TrimSpace(strings.TrimPrefix(line, "Original Name:"))
			if strings.EqualFold(originalName, "wgsplitdrv.inf") && publishedName != "" {
				return publishedName, nil
			}
		}
	}
	return "", windows.ERROR_NOT_FOUND
}

func InstallDriver() error {
	infPath, err := driverInfPath()
	if err != nil {
		log.Printf("Split-tunnel driver install failed while locating INF: %v", err)
		return err
	}
	sysSourcePath, err := driverSysSourcePath()
	if err != nil {
		log.Printf("Split-tunnel driver install failed while locating SYS: %v", err)
		return err
	}
	if _, err := os.Stat(sysSourcePath); err != nil {
		log.Printf("Split-tunnel driver install failed while checking SYS path %q: %v", sysSourcePath, err)
		return err
	}
	if err := runPnPUtil("/add-driver", infPath, "/install"); err != nil {
		log.Printf("Split-tunnel driver install failed while staging %q: %v", infPath, err)
		return err
	}
	input, err := os.ReadFile(sysSourcePath)
	if err != nil {
		log.Printf("Split-tunnel driver install failed while reading %q: %v", sysSourcePath, err)
		return err
	}
	if err := os.WriteFile(installedDriverSysPath(), input, 0o644); err != nil {
		log.Printf("Split-tunnel driver install failed while writing %q: %v", installedDriverSysPath(), err)
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		log.Printf("Split-tunnel driver install failed while connecting to SCM: %v", err)
		return err
	}
	defer m.Disconnect()

	service, err := m.OpenService(DriverServiceName)
	if err != nil {
		service, err = m.CreateService(DriverServiceName, installedDriverSysPath(), mgr.Config{
			ServiceType:  windows.SERVICE_KERNEL_DRIVER,
			StartType:    mgr.StartManual,
			ErrorControl: mgr.ErrorNormal,
			DisplayName:  "WireGuard Split Tunnel Driver",
		})
		if err != nil {
			log.Printf("Split-tunnel driver install failed while creating service %q: %v", DriverServiceName, err)
			return err
		}
	} else {
		err = service.UpdateConfig(mgr.Config{
			ServiceType:  windows.SERVICE_KERNEL_DRIVER,
			StartType:    mgr.StartManual,
			ErrorControl: mgr.ErrorNormal,
			DisplayName:  "WireGuard Split Tunnel Driver",
		})
		if err != nil {
			service.Close()
			log.Printf("Split-tunnel driver install failed while updating service %q: %v", DriverServiceName, err)
			return err
		}
	}
	defer service.Close()
	err = service.Start()
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		log.Printf("Split-tunnel driver install failed while starting service %q: %v", DriverServiceName, err)
		return err
	}
	log.Printf("Split-tunnel driver install completed successfully")
	return nil
}

func UninstallDriver() error {
	m, err := mgr.Connect()
	if err == nil {
		service, openErr := m.OpenService(DriverServiceName)
		if openErr == nil {
			_, _ = service.Control(svc.Stop)
			_ = service.Delete()
			service.Close()
		}
		m.Disconnect()
	}
	_ = os.Remove(installedDriverSysPath())
	publishedName, err := findInstalledDriverPublishedName()
	if err != nil {
		if err == windows.ERROR_NOT_FOUND {
			return nil
		}
		return err
	}
	return runPnPUtil("/delete-driver", publishedName, "/uninstall", "/force")
}

func InstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		log.Printf("Split-tunnel service install failed while connecting to SCM: %v", err)
		return err
	}
	defer m.Disconnect()

	path, err := os.Executable()
	if err != nil {
		log.Printf("Split-tunnel service install failed while resolving executable path: %v", err)
		return err
	}
	service, err := m.OpenService(ServiceName)
	if err == nil {
		status, err := service.Query()
		if err == nil && status.State != svc.Stopped {
			service.Close()
			return nil
		}
		service.Delete()
		service.Close()
		for {
			service, err = m.OpenService(ServiceName)
			if err != nil {
				break
			}
			service.Close()
			time.Sleep(time.Second / 3)
		}
	}

	service, err = m.CreateService(ServiceName, path, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  "WireGuard Split Tunnel",
	}, "/splittunnelservice")
	if err != nil {
		log.Printf("Split-tunnel service install failed while creating service %q: %v", ServiceName, err)
		return err
	}
	defer service.Close()
	if err := service.Start(); err != nil {
		log.Printf("Split-tunnel service install failed while starting service %q: %v", ServiceName, err)
		return err
	}
	log.Printf("Split-tunnel service install completed successfully")
	return nil
}

func EnsureServiceRunning() error {
	m, err := mgr.Connect()
	if err != nil {
		log.Printf("Split-tunnel service availability check failed while connecting to SCM: %v", err)
		return err
	}
	defer m.Disconnect()

	service, err := m.OpenService(ServiceName)
	if err != nil {
		log.Printf("Split-tunnel service %q is unavailable: %v", ServiceName, err)
		return err
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		log.Printf("Split-tunnel service %q query failed: %v", ServiceName, err)
		return err
	}
	if status.State == svc.Running || status.State == svc.StartPending {
		return nil
	}
	if err := service.Start(); err != nil {
		log.Printf("Split-tunnel service %q failed to start: %v", ServiceName, err)
		return err
	}
	for range 30 {
		time.Sleep(100 * time.Millisecond)
		status, err = service.Query()
		if err != nil {
			log.Printf("Split-tunnel service %q query during startup failed: %v", ServiceName, err)
			return err
		}
		if status.State == svc.Running {
			return nil
		}
		if status.State == svc.Stopped {
			break
		}
	}
	log.Printf("Split-tunnel service %q failed to reach running state before timeout", ServiceName)
	return windows.ERROR_SERVICE_REQUEST_TIMEOUT
}

func EnsureDriverInstalled() error {
	if err := ensureDriverServicePresent(); err == nil {
		return nil
	}
	log.Printf("Split-tunnel driver service %q is unavailable; attempting install", DriverServiceName)
	return InstallDriver()
}

func ensureDriverServicePresent() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	service, err := m.OpenService(DriverServiceName)
	if err != nil {
		return err
	}
	service.Close()
	return nil
}

func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	service, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	service.Control(svc.Stop)
	return service.Delete()
}
