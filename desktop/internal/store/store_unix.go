//go:build !windows

package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var storeAAD = []byte("veilvpn_desktop_profiles_v1")

func platformDefaultDir() (string, error) {
	if os.Geteuid() == 0 {
		if u := detectInvokingDesktopUser(); u != nil {
			return filepath.Join(u.HomeDir, ".config", "veilvpn"), nil
		}
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "veilvpn"), nil
}

func expectedOwner() (uid int, gid int, enforce bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	u := detectInvokingDesktopUser()
	if u == nil {
		return 0, 0, false
	}
	uVal, err1 := strconv.Atoi(u.Uid)
	gVal, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uVal <= 0 {
		return 0, 0, false
	}
	return uVal, gVal, true
}

// openDirNoFollow walks every path segment from "/" using O_DIRECTORY|O_NOFOLLOW
// so no intermediate or final symlink component can ever redirect root operations.
func openDirNoFollow(dir string) (int, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return -1, err
	}
	trimmed := strings.Trim(abs, "/")
	if trimmed == "" {
		return -1, errors.New("refusing root directory '/' as config store")
	}
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			_ = unix.Close(curFD)
			return -1, errors.New("unexpected '..' segment in config dir")
		}
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, err
		}
		curFD = nextFD
	}

	if uid, _, hasTargetUser := expectedOwner(); hasTargetUser {
		var st unix.Stat_t
		if err := unix.Fstat(curFD, &st); err != nil {
			_ = unix.Close(curFD)
			return -1, err
		}
		if int(st.Uid) != uid && int(st.Uid) != 0 {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("config dir %q has unexpected owner uid %d", abs, st.Uid)
		}
	}
	return curFD, nil
}

// platformEnsureSafeDir safely creates/verifies the config directory component-by-component
// without following symlinks and without ever chowning pre-existing root-owned directories.
func platformEnsureSafeDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	trimmed := strings.Trim(abs, "/")
	if trimmed == "" {
		return errors.New("refusing root directory '/' as config store")
	}
	uid, gid, hasTargetUser := expectedOwner()
	var userHomeConfig string
	if hasTargetUser {
		if u := detectInvokingDesktopUser(); u != nil {
			userHomeConfig = filepath.Join(u.HomeDir, ".config")
		}
	}

	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open root dir: %w", err)
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	segs := strings.Split(trimmed, "/")
	built := ""
	createdFinal := false
	for idx, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		built += "/" + seg
		isFinal := (idx == len(segs)-1)

		nextFD, oErr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(oErr, syscall.ENOENT) {
			mErr := unix.Mkdirat(curFD, seg, 0o700)
			created := (mErr == nil)
			if mErr != nil && !errors.Is(mErr, syscall.EEXIST) {
				return fmt.Errorf("create dir %q: %w", built, mErr)
			}
			nextFD, oErr = unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if oErr != nil {
				return fmt.Errorf("open newly created dir %q: %w", built, oErr)
			}
			// Safely fchown ONLY when THIS process actually created the directory (not on EEXIST race!)
			if created && hasTargetUser && (isFinal || built == userHomeConfig) {
				var cst unix.Stat_t
				if unix.Fstat(nextFD, &cst) == nil && int(cst.Uid) == 0 {
					_ = unix.Fchown(nextFD, uid, gid)
					_ = unix.Fchmod(nextFD, 0o700)
				}
			}
			if created && isFinal {
				createdFinal = true
			}
		} else if oErr != nil {
			return fmt.Errorf("unsafe or inaccessible config dir component %q: %w", built, oErr)
		}

		_ = unix.Close(curFD)
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		return err
	}
	if hasTargetUser && int(st.Uid) != uid && int(st.Uid) != 0 {
		return fmt.Errorf("config dir %q has unexpected owner uid %d", abs, st.Uid)
	}
	// Tighten permissions only when owned by target user or freshly created (never chmod arbitrary root dirs like /etc!)
	if createdFinal || (hasTargetUser && int(st.Uid) == uid) || (!hasTargetUser && int(st.Uid) == os.Geteuid()) {
		_ = unix.Fchmod(curFD, 0o700)
	}
	return nil
}

func platformReadFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	dirFD, err := openDirNoFollow(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	defer unix.Close(dirFD)

	base := filepath.Base(path)
	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		zeroBytes(data)
		return nil, errors.New("file exceeds maximum allowed size")
	}
	return data, nil
}

func platformAtomicWriteFile(targetPath string, data []byte) error {
	dirFD, err := openDirNoFollow(filepath.Dir(targetPath))
	if err != nil {
		return fmt.Errorf("open store directory safely: %w", err)
	}
	defer unix.Close(dirFD)

	base := filepath.Base(targetPath)
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := "." + base + "." + hex.EncodeToString(rnd[:]) + ".tmp"

	fd, err := unix.Openat(dirFD, tmpName, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(filepath.Dir(targetPath), tmpName))
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if uid, gid, ok := expectedOwner(); ok {
		if err := f.Chown(uid, gid); err != nil {
			_ = f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, base); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

func detectInvokingDesktopUser() *user.User {
	if pkUID := os.Getenv("PKEXEC_UID"); pkUID != "" {
		if u, err := user.LookupId(pkUID); err == nil {
			return u
		}
	}
	if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil {
			return u
		}
	}
	return nil
}

func (s *ProfileStore) getOrCreateMasterKey() ([]byte, error) {
	keyPath := filepath.Join(s.dir, "master.key")
	if data, err := platformReadFileNoFollow(keyPath, 64); err == nil {
		if len(data) != 32 {
			zeroBytes(data)
			return nil, errors.New("corrupt master.key length")
		}
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := platformAtomicWriteFile(keyPath, key); err != nil {
		zeroBytes(key)
		return nil, err
	}
	return key, nil
}

func (s *ProfileStore) encryptBlob(plain []byte) ([]byte, error) {
	key, err := s.getOrCreateMasterKey()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 1+len(nonce), 1+len(nonce)+len(plain)+gcm.Overhead())
	out[0] = byte(len(nonce))
	copy(out[1:], nonce)
	return gcm.Seal(out, nonce, plain, storeAAD), nil
}

func (s *ProfileStore) decryptBlob(blob []byte) ([]byte, error) {
	if len(blob) < 14 {
		return nil, errors.New("encrypted store truncated")
	}
	ivLen := int(blob[0])
	if ivLen < 12 || len(blob) <= 1+ivLen {
		return nil, errors.New("corrupt GCM nonce header")
	}
	key, err := s.getOrCreateMasterKey()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if ivLen != gcm.NonceSize() {
		return nil, errors.New("unexpected GCM nonce length")
	}
	return gcm.Open(nil, blob[1:1+ivLen], blob[1+ivLen:], storeAAD)
}
