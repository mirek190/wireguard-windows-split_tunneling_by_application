/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/elevate"
	"golang.zx2c4.com/wireguard/windows/l18n"
	"golang.zx2c4.com/wireguard/windows/manager"
	"golang.zx2c4.com/wireguard/windows/ringlogger"
	"golang.zx2c4.com/wireguard/windows/splittunnel"
	"golang.zx2c4.com/wireguard/windows/tunnel"
	"golang.zx2c4.com/wireguard/windows/ui"
	"golang.zx2c4.com/wireguard/windows/updater"
)

func setLogFile() {
	logHandle, err := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	if logHandle == 0 || err != nil {
		logHandle, err = windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	}
	if logHandle == 0 || err != nil {
		log.SetOutput(io.Discard)
	} else {
		log.SetOutput(os.NewFile(uintptr(logHandle), "stderr"))
	}
}

func fatal(v ...any) {
	if log.Writer() == io.Discard {
		windows.MessageBox(0, windows.StringToUTF16Ptr(fmt.Sprint(v...)), windows.StringToUTF16Ptr(l18n.Sprintf("Error")), windows.MB_ICONERROR)
		os.Exit(1)
	} else {
		log.Fatal(append([]any{l18n.Sprintf("Error: ")}, v...))
	}
}

func fatalf(format string, v ...any) {
	fatal(l18n.Sprintf(format, v...))
}

func info(title, format string, v ...any) {
	if log.Writer() == io.Discard {
		windows.MessageBox(0, windows.StringToUTF16Ptr(l18n.Sprintf(format, v...)), windows.StringToUTF16Ptr(title), windows.MB_ICONINFORMATION)
	} else {
		log.Printf(title+":\n"+format, v...)
	}
}

func usage() {
	flags := [...]string{
		l18n.Sprintf("(no argument): elevate and install manager service"),
		"/installmanagerservice",
		"/installmanagerservicequiet",
		"/installtunnelservice CONFIG_PATH",
		"/installsplittunneldriver",
		"/installsplittunnelservice",
		"/uninstallmanagerservice",
		"/uninstalltunnelservice TUNNEL_NAME",
		"/uninstallsplittunneldriver",
		"/uninstallsplittunnelservice",
		"/managerservice",
		"/tunnelservice CONFIG_PATH",
		"/splittunnelservice",
		"/splittunnelhealth",
		"/splittunnelquery TUNNEL_NAME",
		"/splittunnelstats TUNNEL_NAME",
		"/ui CMD_READ_HANDLE CMD_WRITE_HANDLE CMD_EVENT_HANDLE LOG_MAPPING_HANDLE",
		"/dumplog [/tail]",
		"/update",
		"/removedriver",
	}
	builder := strings.Builder{}
	for _, flag := range flags {
		builder.WriteString(fmt.Sprintf("    %s\n", flag))
	}
	info(l18n.Sprintf("Command Line Options"), "Usage: %s [\n%s]", os.Args[0], builder.String())
	os.Exit(1)
}

func printSplitTunnelHealth() error {
	client, err := splittunnel.Dial()
	if err != nil {
		log.Printf("Split-tunnel health fell back to direct driver query because pipe %q was unavailable: %v", splittunnel.PipePath, err)
		backend := splittunnel.NewDefaultBackend(nil)
		health := backend.Health()
		log.Printf("Split-tunnel health: backend=%s ready=%t enforcing=%t driver_loaded=%t code=%s message=%s",
			health.Backend, health.Ready, health.Enforcing, health.DriverLoaded, health.ResultCode.String(), health.Message)
		if health.ResultCode != splittunnel.ResultCodeOK {
			return err
		}
		return nil
	}
	defer client.Close()
	health, err := client.Health()
	if health != nil {
		log.Printf("Split-tunnel health: backend=%s ready=%t enforcing=%t driver_loaded=%t code=%s message=%s",
			health.Backend, health.Ready, health.Enforcing, health.DriverLoaded, health.ResultCode.String(), health.Message)
	}
	if err != nil {
		return err
	}
	return nil
}

func printSplitTunnelQuery(tunnelName string) error {
	client, err := splittunnel.Dial()
	if err != nil {
		return err
	}
	defer client.Close()
	query, err := client.QueryPolicy(tunnelName)
	if query != nil {
		log.Printf("Split-tunnel policy: tunnel=%s result=%s present=%t generation=%d applied=%t enforcing=%t ipv4=%t ipv6=%t fail_closed=%t apps=%d",
			tunnelName, query.ResultCode.String(), query.Present, query.Generation, query.BackendApplied, query.BackendEnforcing, query.EnableIPv4, query.EnableIPv6, query.FailClosed, len(query.IncludedApps))
		for _, app := range query.IncludedApps {
			log.Printf("  app=%s", app)
		}
	}
	if err != nil {
		return err
	}
	return nil
}

func printSplitTunnelStats(tunnelName string) error {
	client, err := splittunnel.Dial()
	if err != nil {
		log.Printf("Split-tunnel stats fell back to direct driver query because pipe %q was unavailable: %v", splittunnel.PipePath, err)
		backend := splittunnel.NewDefaultBackend(nil)
		stats := backend.QueryStats(tunnelName)
		log.Printf("Split-tunnel stats: tunnel=%s result=%s present=%t generation=%d applied=%t enforcing=%t matches=%d blocks=%d proxy_active=%d proxy_tx_bytes=%d proxy_rx_bytes=%d",
			tunnelName, stats.ResultCode.String(), stats.Present, stats.Generation, stats.BackendApplied, stats.BackendEnforcing, stats.MatchCount, stats.BlockCount, stats.ProxyActive, stats.ProxyTxBytes, stats.ProxyRxBytes)
		return nil
	}
	defer client.Close()
	stats, err := client.QueryStats(tunnelName)
	if stats != nil {
		log.Printf("Split-tunnel stats: tunnel=%s result=%s present=%t generation=%d applied=%t enforcing=%t matches=%d blocks=%d proxy_active=%d proxy_tx_bytes=%d proxy_rx_bytes=%d",
			tunnelName, stats.ResultCode.String(), stats.Present, stats.Generation, stats.BackendApplied, stats.BackendEnforcing, stats.MatchCount, stats.BlockCount, stats.ProxyActive, stats.ProxyTxBytes, stats.ProxyRxBytes)
	}
	if err != nil {
		return err
	}
	return nil
}

func checkForWow64() {
	b, err := func() (bool, error) {
		var processMachine, nativeMachine uint16
		err := windows.IsWow64Process2(windows.CurrentProcess(), &processMachine, &nativeMachine)
		if err == nil {
			var IMAGE_FILE_MACHINE_THIS uint16
			switch runtime.GOARCH {
			case "amd64":
				IMAGE_FILE_MACHINE_THIS = pe.IMAGE_FILE_MACHINE_AMD64
			case "386":
				IMAGE_FILE_MACHINE_THIS = pe.IMAGE_FILE_MACHINE_I386
			case "arm64":
				IMAGE_FILE_MACHINE_THIS = pe.IMAGE_FILE_MACHINE_ARM64
			}
			return processMachine != pe.IMAGE_FILE_MACHINE_UNKNOWN || nativeMachine != IMAGE_FILE_MACHINE_THIS, nil
		}
		if !errors.Is(err, windows.ERROR_PROC_NOT_FOUND) {
			return false, err
		}
		var b bool
		err = windows.IsWow64Process(windows.CurrentProcess(), &b)
		if err != nil {
			return false, err
		}
		return b, nil
	}()
	if err != nil {
		fatalf("Unable to determine whether the process is running under WOW64: %v", err)
	}
	if b {
		fatalf("You must use the native version of WireGuard on this computer.")
	}
}

func checkForAdminGroup() {
	// This is not a security check, but rather a user-confusion one.
	var processToken windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &processToken)
	if err != nil {
		fatalf("Unable to open current process token: %v", err)
	}
	defer processToken.Close()
	if !elevate.TokenIsElevatedOrElevatable(processToken) {
		fatalf("WireGuard may only be used by users who are a member of the Builtin %s group.", elevate.AdminGroupName())
	}
}

func checkForAdminDesktop() {
	adminDesktop, err := elevate.IsAdminDesktop()
	if !adminDesktop && err == nil {
		fatalf("WireGuard is running, but the UI is only accessible from desktops of the Builtin %s group.", elevate.AdminGroupName())
	}
}

func execElevatedManagerServiceInstaller() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	err = elevate.ShellExecute(path, "/installmanagerservice", "", windows.SW_SHOW)
	if err != nil && err != windows.ERROR_CANCELLED {
		return err
	}
	os.Exit(0)
	return windows.ERROR_UNHANDLED_EXCEPTION // Not reached
}

func pipeFromHandleArgument(handleStr string) (*os.File, error) {
	handleInt, err := strconv.ParseUint(handleStr, 10, 64)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handleInt), "pipe"), nil
}

func main() {
	if windows.SetDllDirectory("") != nil || windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32) != nil {
		panic("failed to restrict dll search path")
	}

	setLogFile()
	checkForWow64()

	if len(os.Args) <= 1 {
		if ui.RaiseUI() {
			return
		}
		checkForAdminGroup()
		err := execElevatedManagerServiceInstaller()
		if err != nil {
			fatal(err)
		}
		return
	}
	switch os.Args[1] {
	case "/installmanagerservice":
		if len(os.Args) != 2 {
			usage()
		}
		go ui.WaitForRaiseUIThenQuit()
		err := manager.InstallManager()
		if err != nil {
			if err == manager.ErrManagerAlreadyRunning {
				if ui.RaiseUI() {
					return
				}
				checkForAdminDesktop()
			}
			fatal(err)
		}
		checkForAdminDesktop()
		time.Sleep(30 * time.Second)
		fatalf("WireGuard system tray icon did not appear after 30 seconds.")
		return
	case "/installmanagerservicequiet":
		if len(os.Args) != 2 {
			usage()
		}
		err := manager.InstallManager()
		if err != nil && err != manager.ErrManagerAlreadyRunning {
			fatal(err)
		}
		return
	case "/uninstallmanagerservice":
		if len(os.Args) != 2 {
			usage()
		}
		err := manager.UninstallManager()
		if err != nil {
			fatal(err)
		}
		return
	case "/managerservice":
		if len(os.Args) != 2 {
			usage()
		}
		err := manager.Run()
		if err != nil {
			fatal(err)
		}
		return
	case "/installtunnelservice":
		if len(os.Args) != 3 {
			usage()
		}
		err := manager.InstallTunnel(os.Args[2])
		if err != nil {
			fatal(err)
		}
		return
	case "/installsplittunnelservice":
		if len(os.Args) != 2 {
			usage()
		}
		err := splittunnel.InstallService()
		if err != nil {
			fatal(err)
		}
		return
	case "/installsplittunneldriver":
		if len(os.Args) != 2 {
			usage()
		}
		err := splittunnel.InstallDriver()
		if err != nil {
			fatal(err)
		}
		return
	case "/uninstalltunnelservice":
		if len(os.Args) != 3 {
			usage()
		}
		err := manager.UninstallTunnel(os.Args[2])
		if err != nil {
			fatal(err)
		}
		return
	case "/uninstallsplittunnelservice":
		if len(os.Args) != 2 {
			usage()
		}
		err := splittunnel.UninstallService()
		if err != nil {
			fatal(err)
		}
		return
	case "/uninstallsplittunneldriver":
		if len(os.Args) != 2 {
			usage()
		}
		err := splittunnel.UninstallDriver()
		if err != nil {
			fatal(err)
		}
		return
	case "/tunnelservice":
		if len(os.Args) != 3 {
			usage()
		}
		err := tunnel.Run(os.Args[2])
		if err != nil {
			fatal(err)
		}
		return
	case "/splittunnelservice":
		if len(os.Args) != 2 {
			usage()
		}
		err := splittunnel.Run()
		if err != nil {
			fatal(err)
		}
		return
	case "/splittunnelhealth":
		if len(os.Args) != 2 {
			usage()
		}
		err := printSplitTunnelHealth()
		if err != nil {
			fatal(err)
		}
		return
	case "/splittunnelquery":
		if len(os.Args) != 3 {
			usage()
		}
		err := printSplitTunnelQuery(os.Args[2])
		if err != nil {
			fatal(err)
		}
		return
	case "/splittunnelstats":
		if len(os.Args) != 3 {
			usage()
		}
		err := printSplitTunnelStats(os.Args[2])
		if err != nil {
			fatal(err)
		}
		return
	case "/ui":
		if len(os.Args) != 6 {
			usage()
		}
		var processToken windows.Token
		isAdmin := false
		err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &processToken)
		if err == nil {
			isAdmin = elevate.TokenIsElevatedOrElevatable(processToken)
			processToken.Close()
		}
		if isAdmin {
			err := elevate.DropAllPrivileges(false)
			if err != nil {
				fatal(err)
			}
		}
		readPipe, err := pipeFromHandleArgument(os.Args[2])
		if err != nil {
			fatal(err)
		}
		writePipe, err := pipeFromHandleArgument(os.Args[3])
		if err != nil {
			fatal(err)
		}
		eventPipe, err := pipeFromHandleArgument(os.Args[4])
		if err != nil {
			fatal(err)
		}
		ringlogger.Global, err = ringlogger.NewRingloggerFromInheritedMappingHandle(os.Args[5], "GUI")
		if err != nil {
			fatal(err)
		}
		manager.InitializeIPCClient(readPipe, writePipe, eventPipe)
		ui.IsAdmin = isAdmin
		ui.RunUI()
		return
	case "/dumplog":
		if len(os.Args) != 2 && len(os.Args) != 3 {
			usage()
		}
		outputHandle, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
		if err != nil {
			fatal(err)
		}
		if outputHandle == 0 {
			fatal("Stdout must be set")
		}
		file := os.NewFile(uintptr(outputHandle), "stdout")
		defer file.Close()
		logPath, err := conf.LogFile(false)
		if err != nil {
			fatal(err)
		}
		err = ringlogger.DumpTo(logPath, file, len(os.Args) == 3 && os.Args[2] == "/tail")
		if err != nil {
			fatal(err)
		}
		return
	case "/update":
		if len(os.Args) != 2 {
			usage()
		}
		for progress := range updater.DownloadVerifyAndExecute(0) {
			if len(progress.Activity) > 0 {
				if progress.BytesTotal > 0 || progress.BytesDownloaded > 0 {
					var percent float64
					if progress.BytesTotal > 0 {
						percent = float64(progress.BytesDownloaded) / float64(progress.BytesTotal) * 100.0
					}
					log.Printf("%s: %d/%d (%.2f%%)\n", progress.Activity, progress.BytesDownloaded, progress.BytesTotal, percent)
				} else {
					log.Println(progress.Activity)
				}
			}
			if progress.Error != nil {
				log.Printf("Error: %v\n", progress.Error)
			}
			if progress.Complete || progress.Error != nil {
				return
			}
		}
		return
	case "/removedriver":
		if len(os.Args) != 2 {
			usage()
		}
		_ = driver.UninstallLegacyWintun() // Best effort
		err := driver.Uninstall()
		if err != nil {
			fatal(err)
		}
		return
	}
	usage()
}
