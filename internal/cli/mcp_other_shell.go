//go:build !unix && !windows

package cli

import (
	"errors"
	"os"
)

var errMCPPlatform = errors.New("cynative mcp: process streams unsupported on this platform")

func duplicateMCPStderr() (*os.File, error) { return nil, errMCPPlatform }

func divertMCPStderr(*os.File) error { return errMCPPlatform }

func mcpSignals(stop func()) func() { return watchMCPSignals(stop, os.Interrupt) }
