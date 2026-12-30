package cloudauth

import (
	"errors"
	"io/fs"
	"net"
)

// NothingListens reports whether a connection failed because no server accepted
// it. A timeout, a block by local policy or a connection that broke off later
// does not show that the server is absent.
func NothingListens(err error) bool {
	conn, ok := errors.AsType[*net.OpError](err)

	return ok && conn.Op == "dial" && !conn.Timeout() && !errors.Is(err, fs.ErrPermission)
}
