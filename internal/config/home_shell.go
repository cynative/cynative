package config

import "os/user"

// accountHome returns the home directory the OS records for the running
// account, or "" when it has none. The cloud SDKs use it when HOME is unset.
func accountHome() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}

	return u.HomeDir
}
