/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

type resultError struct {
	code    ResultCode
	message string
}

func (e *resultError) Error() string {
	return e.message
}

func newResultError(code ResultCode, message string) error {
	return &resultError{code: code, message: message}
}

func resultCodeFromError(err error, fallback ResultCode) ResultCode {
	if err == nil {
		return ResultCodeOK
	}
	if typed, ok := err.(*resultError); ok {
		return typed.code
	}
	return fallback
}
