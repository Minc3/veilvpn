//go:build windows

package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dpapiEntropy = []byte("veilvpn_desktop_profiles_v1")
)

func platformDefaultDir() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "VeilVPN"), nil
}

func platformEnsureSafeDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

func platformReadFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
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
	dir := filepath.Dir(targetPath)
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, "."+filepath.Base(targetPath)+"."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// ReplaceFileW / MoveFileExW with MOVEFILE_REPLACE_EXISTING for atomic replace on Windows
	fromPtr, err1 := windows.UTF16PtrFromString(tmpPath)
	toPtr, err2 := windows.UTF16PtrFromString(targetPath)
	if err1 == nil && err2 == nil {
		if err := windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err == nil {
			return nil
		}
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// encryptBlob protects profile JSON using Windows DPAPI bound to the current user account.
func (s *ProfileStore) encryptBlob(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("empty plaintext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(plain)),
		Data: &plain[0],
	}
	entropyBlob := windows.DataBlob{
		Size: uint32(len(dpapiEntropy)),
		Data: &dpapiEntropy[0],
	}
	var outBlob windows.DataBlob
	err := windows.CryptProtectData(
		&inBlob,
		nil,
		&entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	if err != nil {
		return nil, fmt.Errorf("DPAPI CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

func (s *ProfileStore) decryptBlob(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("empty ciphertext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(blob)),
		Data: &blob[0],
	}
	entropyBlob := windows.DataBlob{
		Size: uint32(len(dpapiEntropy)),
		Data: &dpapiEntropy[0],
	}
	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(
		&inBlob,
		nil,
		&entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	if err != nil {
		return nil, fmt.Errorf("DPAPI CryptUnprotectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	zeroBytes(unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}
