//go:build !windows

package ui

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// LaunchDesktopWindow opens VeilVPN in a dedicated chromeless desktop app window when a Chromium-based
// browser is available on Ubuntu/Linux, falling back gracefully to xdg-open.
// When VeilVPN itself runs as root (via sudo or pkexec), the GUI window is automatically de-escalated
// back to the original desktop user so Chromium runs safely with full sandbox enabled!
func LaunchDesktopWindow(authURL string) error {
	targetUser := detectDesktopUser()

	var homeDir string
	if targetUser != nil {
		homeDir = targetUser.HomeDir
	} else {
		homeDir, _ = os.UserHomeDir()
	}
	profileDir := filepath.Join(homeDir, ".cache", "veilvpn-app-window")

	chromiumBins := []string{
		"google-chrome",
		"google-chrome-stable",
		"chromium",
		"chromium-browser",
		"brave-browser",
		"microsoft-edge",
		"microsoft-edge-stable",
	}

	var bin string
	var args []string
	for _, candidate := range chromiumBins {
		if path, err := exec.LookPath(candidate); err == nil {
			bin = path
			args = []string{
				"--app=" + authURL,
				"--class=VeilVPN",
				"--window-size=980,780",
				"--user-data-dir=" + profileDir,
				"--no-first-run",
				"--no-default-browser-check",
			}
			break
		}
	}
	if bin == "" {
		if path, err := exec.LookPath("xdg-open"); err == nil {
			bin = path
			args = []string{authURL}
		} else {
			return fmt.Errorf("no desktop browser found; open %s manually", authURL)
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil

	if os.Geteuid() == 0 && targetUser != nil {
		uid, err1 := strconv.Atoi(targetUser.Uid)
		gid, err2 := strconv.Atoi(targetUser.Gid)
		if err1 == nil && err2 == nil && uid != 0 {
			var groups []uint32
			if gids, gErr := targetUser.GroupIds(); gErr == nil {
				for _, g := range gids {
					if v, pErr := strconv.ParseUint(g, 10, 32); pErr == nil {
						groups = append(groups, uint32(v))
					}
				}
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{
					Uid:    uint32(uid),
					Gid:    uint32(gid),
					Groups: groups,
				},
			}
			cmd.Env = buildUserEnv(targetUser, uid)
		}
	}

	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func detectDesktopUser() *user.User {
	if os.Geteuid() != 0 {
		u, _ := user.Current()
		return u
	}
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

func buildUserEnv(u *user.User, uid int) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+4)
	hasDisplay := false
	hasRuntime := false
	for _, kv := range env {
		switch {
		case len(kv) >= 5 && kv[:5] == "HOME=":
			continue
		case len(kv) >= 5 && kv[:5] == "USER=":
			continue
		case len(kv) >= 8 && kv[:8] == "DISPLAY=":
			hasDisplay = true
		case len(kv) >= 16 && kv[:16] == "XDG_RUNTIME_DIR=":
			hasRuntime = true
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+u.HomeDir, "USER="+u.Username)
	if !hasDisplay {
		out = append(out, "DISPLAY=:0")
	}
	if !hasRuntime {
		out = append(out, fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid))
	}
	return out
}
