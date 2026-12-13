//go:build !linux

package privdrop

import "errors"

func Drop(uid, gid int) error {
	return errors.New("privilege dropping is only supported on Linux")
}

func HardenMemory() error {
	return nil
}
