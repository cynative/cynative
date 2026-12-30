package cloudauth_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/cynative/cynative/internal/auth/cloudauth"
)

func TestNothingListens(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		{"timeout", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}, false},
		{"blocked by a firewall", &net.OpError{Op: "dial", Err: syscall.EACCES}, false},
		{"reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
		{"unknown", errors.New("boom"), false},
	} {
		if got := cloudauth.NothingListens(fmt.Errorf("probe: %w", tc.err)); got != tc.want {
			t.Errorf("%s: NothingListens = %v, want %v", tc.name, got, tc.want)
		}
	}
}
