//go:build linux

package privdrop

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Drop permanently transitions ALL OS threads of the Go process to the unprivileged uid/gid,
// drops the Linux capability bounding set, clears supplementary groups, uses
// setresgid/setresuid and verifies root cannot be regained, clears all capabilities
// process-wide via AllThreadsSyscall, sets PR_SET_NO_NEW_PRIVS on every thread,
// and disables core dumps / ptrace attach (PR_SET_DUMPABLE=0) with RLIMIT_CORE=0.
func Drop(uid, gid int) error {
	if uid <= 0 || gid <= 0 {
		return fmt.Errorf("refusing to drop privileges to root uid=%d gid=%d", uid, gid)
	}

	if err := HardenMemory(); err != nil {
		return err
	}

	if os.Geteuid() == 0 {
		// Best-effort drop every capability from the bounding set across ALL OS threads
		// (critical on bare-metal/systemd; no-op inside containers that already dropped CAP_SETPCAP).
		for capNum := uintptr(0); capNum <= 63; capNum++ {
			_, _, _ = syscall.AllThreadsSyscall6(
				unix.SYS_PRCTL,
				unix.PR_CAPBSET_DROP,
				capNum,
				0, 0, 0, 0,
			)
		}

		if err := unix.Setgroups([]int{}); err != nil {
			return fmt.Errorf("clear supplementary groups: %w", err)
		}
		if err := unix.Setresgid(gid, gid, gid); err != nil {
			return fmt.Errorf("setresgid(%d): %w", gid, err)
		}
		if err := unix.Setresuid(uid, uid, uid); err != nil {
			return fmt.Errorf("setresuid(%d): %w", uid, err)
		}
	}

	// Verify real, effective, AND saved UID/GID cannot regain root.
	ruid, euid := unix.Getuid(), unix.Geteuid()
	rgid, egid := unix.Getgid(), unix.Getegid()
	if ruid != uid || euid != uid || rgid != gid || egid != gid || ruid == 0 || euid == 0 || rgid == 0 || egid == 0 {
		return fmt.Errorf("privilege drop verification failed (ruid=%d euid=%d rgid=%d egid=%d want=%d:%d)",
			ruid, euid, rgid, egid, uid, gid)
	}
	if err := unix.Setuid(0); err == nil {
		return fmt.Errorf("privilege drop verification failed: process was able to regain root uid")
	}
	if err := unix.Setgid(0); err == nil {
		return fmt.Errorf("privilege drop verification failed: process was able to regain root gid")
	}

	// Re-apply PR_SET_DUMPABLE=0 AFTER credential transition (Linux kernel resets dumpable to fs.suid_dumpable).
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl post-setresuid PR_SET_DUMPABLE=0: %w", errno)
	}

	// Clear all effective, permitted, and inheritable capabilities across ALL OS threads.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	); errno != 0 {
		return fmt.Errorf("capset clear all threads: %w", errno)
	}

	// Clear ambient capabilities across ALL OS threads (best effort on older kernels).
	_, _, _ = syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0)

	// Ensure no future execve or syscall on ANY OS thread can re-acquire privileges.
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl all-threads PR_SET_NO_NEW_PRIVS: %w", errno)
	}

	return nil
}

// HardenMemory disables core dumps (RLIMIT_CORE=0) and non-root ptrace attach (PR_SET_DUMPABLE=0).
func HardenMemory() error {
	zeroCore := &unix.Rlimit{Cur: 0, Max: 0}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, zeroCore); err != nil {
		return fmt.Errorf("setrlimit RLIMIT_CORE=0: %w", err)
	}
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl PR_SET_DUMPABLE=0: %w", errno)
	}
	return nil
}
