/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package ui

import "github.com/lxn/walk"

var (
	windowBackgroundBrush walk.Brush
	pageBackgroundBrush   walk.Brush
	panelBackgroundBrush  walk.Brush
)

func initTheme() error {
	if windowBackgroundBrush == nil {
		brush, err := walk.NewSolidColorBrush(walk.RGB(242, 245, 249))
		if err != nil {
			return err
		}
		windowBackgroundBrush = brush
	}
	if pageBackgroundBrush == nil {
		brush, err := walk.NewSolidColorBrush(walk.RGB(255, 255, 255))
		if err != nil {
			return err
		}
		pageBackgroundBrush = brush
	}
	if panelBackgroundBrush == nil {
		brush, err := walk.NewSolidColorBrush(walk.RGB(248, 250, 252))
		if err != nil {
			return err
		}
		panelBackgroundBrush = brush
	}
	return nil
}

func applyWindowTheme(form walk.Form) error {
	if err := initTheme(); err != nil {
		return err
	}
	form.SetBackground(windowBackgroundBrush)
	return nil
}

func applyPageTheme(w walk.Window) error {
	if err := initTheme(); err != nil {
		return err
	}
	w.SetBackground(pageBackgroundBrush)
	return nil
}

func applyPanelTheme(w walk.Window) error {
	if err := initTheme(); err != nil {
		return err
	}
	w.SetBackground(panelBackgroundBrush)
	return nil
}
