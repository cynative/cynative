//go:build unix

package auth

import "golang.org/x/sys/unix"

// Prevent a FIFO substituted between Stat and Open from blocking discovery.
const credentialOpenFlags = unix.O_NONBLOCK
