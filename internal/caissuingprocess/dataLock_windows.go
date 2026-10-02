//go:build windows

package caissuingprocess

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

var errLockWouldBlock = errors.New("data directory lock would block")

// Windows locks byte ranges, not files. Every process that takes this lock asks
// for the same range, the first byte of the lock file, so that one byte is
// enough for them to exclude each other.
const lockedBytes uint32 = 1

// lockedRange is the region LockFileEx and UnlockFileEx take: offset zero, as
// the zero Overlapped says, and lockedBytes long.
type lockedRange struct {
	handle  windows.Handle
	overlap windows.Overlapped
}

func newLockedRange(lockFile *os.File) *lockedRange {
	return &lockedRange{handle: windows.Handle(lockFile.Fd())}
}

func lockFileExclusive(lockFile *os.File) error {
	region := newLockedRange(lockFile)
	const exclusiveWithoutWaiting = windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY
	err := windows.LockFileEx(region.handle, exclusiveWithoutWaiting, 0, lockedBytes, 0, &region.overlap)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLockWouldBlock
	}
	return err
}

func unlockFileExclusive(lockFile *os.File) error {
	region := newLockedRange(lockFile)
	return windows.UnlockFileEx(region.handle, 0, lockedBytes, 0, &region.overlap)
}
