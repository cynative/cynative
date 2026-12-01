package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log" //nolint:depguard // Redirect the standard logger used by libraries.
	"os"
	"os/signal"

	"github.com/cynative/cynative/internal/mcpserver"
)

func openMCPStreams() (mcpStreams, error) {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return mcpStreams{}, fmt.Errorf("open null device: %w", err)
	}
	pipeIn, pipeOut, err := os.Pipe()
	if err != nil {
		_ = null.Close()
		return mcpStreams{}, fmt.Errorf("open diagnostic pipe: %w", err)
	}
	peer, err := duplicateMCPStderr()
	if err != nil {
		_ = closeMCPFiles(null, pipeIn, pipeOut)
		return mcpStreams{}, err
	}

	in, out := os.Stdin, os.Stdout
	return mcpStreams{
		In: in, Out: out, PeerDiag: peer,
		RouteDiagnostics: func(w io.Writer) error { return routeMCPDiagnostics(null, pipeIn, pipeOut, w) },
		Close:            func() error { return closeMCPFiles(pipeOut, pipeIn, peer, null) },
	}, nil
}

func closeMCPFiles(files ...*os.File) error {
	var err error
	for _, file := range files {
		err = errors.Join(err, file.Close())
	}
	return err
}

func routeMCPDiagnostics(null, pipeIn, pipeOut *os.File, w io.Writer) error {
	if err := divertMCPStderr(null); err != nil {
		return err
	}
	os.Stdin, os.Stdout, os.Stderr = null, pipeOut, pipeOut //nolint:reassign // MCP owns the process streams.
	log.SetOutput(pipeOut)
	go func() { _, _ = io.Copy(w, pipeIn) }()
	return nil
}

func watchMCPSignals(stop func(), watched ...os.Signal) func() {
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(signals, watched...)
	go func() {
		for {
			select {
			case <-signals:
				stop()
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
	}
}

func connectMCP(
	ctx context.Context, server *mcpserver.Server, stdio *mcpserver.Stdio,
) (mcpSession, error) {
	session, err := server.Connect(ctx, stdio.Transport())
	if err != nil {
		return mcpSession{}, err
	}
	return mcpSession{close: session.Close, wait: session.Wait}, nil
}

func exitMCP(code int) { os.Exit(code) }
