/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package ui

import (
	"os"
	"path/filepath"

	"github.com/lxn/walk"

	"golang.zx2c4.com/wireguard/windows/l18n"
	"golang.zx2c4.com/wireguard/windows/manager"
)

type widthAndState struct {
	width int
	state manager.TunnelState
}

type widthAndDllIdx struct {
	width int
	idx   int32
	dll   string
}

var cachedOverlayIconsForWidthAndState = make(map[widthAndState]walk.Image)

func iconWithOverlayForState(state manager.TunnelState, size int) (icon walk.Image, err error) {
	icon = cachedOverlayIconsForWidthAndState[widthAndState{size, state}]
	if icon != nil {
		return
	}

	wireguardIcon, err := loadLogoIcon(size)
	if err != nil {
		wireguardIcon, err = loadSystemIcon("shell32", -16739, size)
		if err != nil {
			return nil, err
		}
	}

	icon = wireguardIcon
	cachedOverlayIconsForWidthAndState[widthAndState{size, state}] = icon

	return
}

var cachedIconsForWidthAndState = make(map[widthAndState]*walk.Icon)

func iconForState(state manager.TunnelState, size int) (icon *walk.Icon, err error) {
	icon = cachedIconsForWidthAndState[widthAndState{size, state}]
	if icon != nil {
		return
	}
	switch state {
	case manager.TunnelStarted:
		icon, err = loadStateIcon("green-dot.ico", 8, size)
	case manager.TunnelStopped:
		icon, err = loadStateIcon("red-dot.ico", 8, size)
	default:
		icon, err = loadStateIcon("dot.ico", 8, size)
	}
	if err == nil {
		cachedIconsForWidthAndState[widthAndState{size, state}] = icon
	}
	return
}

func textForState(state manager.TunnelState, withEllipsis bool) (text string) {
	switch state {
	case manager.TunnelStarted:
		text = l18n.Sprintf("Active")
	case manager.TunnelStarting:
		text = l18n.Sprintf("Activating")
	case manager.TunnelStopped:
		text = l18n.Sprintf("Inactive")
	case manager.TunnelStopping:
		text = l18n.Sprintf("Deactivating")
	case manager.TunnelUnknown:
		text = l18n.Sprintf("Unknown state")
	}
	if withEllipsis {
		switch state {
		case manager.TunnelStarting, manager.TunnelStopping:
			text += "…"
		}
	}
	return
}

var cachedSystemIconsForWidthAndDllIdx = make(map[widthAndDllIdx]*walk.Icon)

func loadSystemIcon(dll string, index int32, size int) (icon *walk.Icon, err error) {
	icon = cachedSystemIconsForWidthAndDllIdx[widthAndDllIdx{size, index, dll}]
	if icon != nil {
		return
	}
	icon, err = walk.NewIconFromSysDLLWithSize(dll, int(index), size)
	if err == nil {
		cachedSystemIconsForWidthAndDllIdx[widthAndDllIdx{size, index, dll}] = icon
	}
	return
}

func loadShieldIcon(size int) (icon *walk.Icon, err error) {
	icon, err = loadSystemIcon("imageres", -1028, size)
	if err != nil {
		icon, err = loadSystemIcon("imageres", 1, size)
	}
	return
}

func loadStateIcon(fileName string, resourceID int, size int) (icon *walk.Icon, err error) {
	for _, candidate := range logoIconPathCandidatesFor(fileName) {
		if _, statErr := os.Stat(candidate); statErr == nil {
			icon, err = walk.NewIconFromFileWithSize(candidate, walk.Size{size, size})
			if err == nil {
				return
			}
		}
	}
	return walk.NewIconFromResourceIdWithSize(resourceID, walk.Size{size, size})
}

var cachedLogoIconsForWidth = make(map[int]*walk.Icon)

func loadLogoIcon(size int) (icon *walk.Icon, err error) {
	icon = cachedLogoIconsForWidth[size]
	if icon != nil {
		return
	}
	for _, candidate := range logoIconPathCandidates() {
		if _, statErr := os.Stat(candidate); statErr == nil {
			icon, err = walk.NewIconFromFileWithSize(candidate, walk.Size{size, size})
			if err == nil {
				cachedLogoIconsForWidth[size] = icon
				return
			}
		}
	}
	icon, err = walk.NewIconFromResourceIdWithSize(7, walk.Size{size, size})
	if err == nil {
		cachedLogoIconsForWidth[size] = icon
	}
	return
}

func logoIconPathCandidates() []string {
	exePath, err := os.Executable()
	if err != nil {
		return logoIconPathCandidatesFor("wireguard.ico")
	}
	exeDir := filepath.Dir(exePath)
	return []string{
		filepath.Join(exeDir, "ui", "icon", "wireguard.ico"),
		filepath.Join(exeDir, "wireguard.ico"),
		filepath.Join("ui", "icon", "wireguard.ico"),
	}
}

func logoIconPathCandidatesFor(fileName string) []string {
	exePath, err := os.Executable()
	if err != nil {
		return []string{
			filepath.Join("ui", "icon", fileName),
		}
	}
	exeDir := filepath.Dir(exePath)
	return []string{
		filepath.Join(exeDir, "ui", "icon", fileName),
		filepath.Join(exeDir, fileName),
		filepath.Join("ui", "icon", fileName),
	}
}
