//go:build !linux || (!amd64 && !arm64)

package sandbox

import "errors"

func Enter() error {
	return errors.New("registry egress sandbox requires Linux amd64 or arm64")
}
