package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Minc3/veilvpn/desktop/internal/configio"
	"github.com/Minc3/veilvpn/desktop/internal/model"
)

// ProfileStore persists VeilVPN profiles encrypted at rest with atomic writes.
type ProfileStore struct {
	mu       sync.RWMutex
	dir      string
	filePath string
	profiles []model.VpnProfile
}

func DefaultDir() (string, error) {
	// Ignore VEILVPN_CONFIG_DIR when elevated via pkexec to prevent untrusted path redirection
	if os.Getenv("PKEXEC_UID") == "" {
		if override := os.Getenv("VEILVPN_CONFIG_DIR"); override != "" {
			return override, nil
		}
	}
	return platformDefaultDir()
}

func Open(dir string) (*ProfileStore, error) {
	if dir == "" {
		var err error
		dir, err = DefaultDir()
		if err != nil {
			return nil, err
		}
	}
	if err := platformEnsureSafeDir(dir); err != nil {
		return nil, err
	}
	s := &ProfileStore{
		dir:      dir,
		filePath: filepath.Join(dir, "profiles.enc"),
	}
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ProfileStore) List() []model.VpnProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.VpnProfile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

func (s *ProfileStore) Get(id string) (model.VpnProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return model.VpnProfile{}, false
}

func (s *ProfileStore) FindByNameOrID(query string) (model.VpnProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.profiles {
		if p.ID == query || p.Name == query {
			return p, true
		}
	}
	return model.VpnProfile{}, false
}

func (s *ProfileStore) DefaultProfile() (model.VpnProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.profiles {
		if p.IsDefault {
			return p, true
		}
	}
	if len(s.profiles) > 0 {
		return s.profiles[0], true
	}
	return model.VpnProfile{}, false
}

func (s *ProfileStore) Upsert(raw model.VpnProfile) (model.VpnProfile, error) {
	p, err := configio.ValidateAndNormalizeProfile(raw)
	if err != nil {
		return model.VpnProfile{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	list := make([]model.VpnProfile, len(s.profiles))
	copy(list, s.profiles)

	// Validate autoSwitchProfileId against existing list
	if p.Routing.AutoSwitchProfileId != nil {
		target := *p.Routing.AutoSwitchProfileId
		found := false
		if target != p.ID {
			for _, ex := range list {
				if ex.ID == target {
					found = true
					break
				}
			}
		}
		if !found {
			p.Routing.AutoSwitchProfileId = nil
		}
	}

	if p.IsDefault {
		for i := range list {
			if list[i].ID != p.ID {
				list[i].IsDefault = false
			}
		}
	}

	replaced := false
	for i := range list {
		if list[i].ID == p.ID {
			list[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		if len(list) == 0 {
			p.IsDefault = true
		}
		list = append(list, p)
	}

	if err := s.saveLocked(list); err != nil {
		return model.VpnProfile{}, err
	}
	s.profiles = list
	return p, nil
}

func (s *ProfileStore) UpsertAll(incoming []model.VpnProfile) ([]model.VpnProfile, error) {
	if len(incoming) == 0 {
		return nil, errors.New("no profiles to import")
	}
	normalized := make([]model.VpnProfile, len(incoming))
	for i, raw := range incoming {
		p, err := configio.ValidateAndNormalizeProfile(raw)
		if err != nil {
			return nil, err
		}
		normalized[i] = p
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	list := make([]model.VpnProfile, len(s.profiles))
	copy(list, s.profiles)

	seenIncomingDefault := false
	for i := range normalized {
		if normalized[i].IsDefault {
			if seenIncomingDefault {
				normalized[i].IsDefault = false
			} else {
				seenIncomingDefault = true
			}
		}
	}
	if len(list) == 0 && !seenIncomingDefault && len(normalized) > 0 {
		normalized[0].IsDefault = true
		seenIncomingDefault = true
	}
	if seenIncomingDefault {
		for i := range list {
			list[i].IsDefault = false
		}
	}

	allIDs := make(map[string]struct{}, len(list)+len(normalized))
	for _, p := range list {
		allIDs[p.ID] = struct{}{}
	}
	for _, p := range normalized {
		allIDs[p.ID] = struct{}{}
	}

	for i, p := range normalized {
		if p.Routing.AutoSwitchProfileId != nil {
			t := *p.Routing.AutoSwitchProfileId
			if _, ok := allIDs[t]; !ok || t == p.ID {
				p.Routing.AutoSwitchProfileId = nil
			}
		}
		normalized[i] = p
		replaced := false
		for j := range list {
			if list[j].ID == p.ID {
				list[j] = p
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, p)
		}
	}

	if err := s.saveLocked(list); err != nil {
		return nil, err
	}
	s.profiles = list
	return normalized, nil
}

func (s *ProfileStore) SetDefault(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	found := false
	list := make([]model.VpnProfile, len(s.profiles))
	for i, p := range s.profiles {
		p.IsDefault = (p.ID == id)
		if p.ID == id {
			found = true
		}
		list[i] = p
	}
	if !found {
		return errors.New("profile not found")
	}
	if err := s.saveLocked(list); err != nil {
		return err
	}
	s.profiles = list
	return nil
}

func (s *ProfileStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	list := make([]model.VpnProfile, 0, len(s.profiles))
	removed := false
	for _, p := range s.profiles {
		if p.ID == id {
			removed = true
			continue
		}
		if p.Routing.AutoSwitchProfileId != nil && *p.Routing.AutoSwitchProfileId == id {
			p.Routing.AutoSwitchProfileId = nil
		}
		list = append(list, p)
	}
	if !removed {
		return errors.New("profile not found")
	}
	if err := s.saveLocked(list); err != nil {
		return err
	}
	s.profiles = list
	return nil
}

const maxStoreFileBytes = 2 * 1024 * 1024

func (s *ProfileStore) loadLocked() error {
	raw, err := platformReadFileNoFollow(s.filePath, maxStoreFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		s.profiles = []model.VpnProfile{}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read encrypted store: %w", err)
	}
	plain, err := s.decryptBlob(raw)
	if err != nil {
		return fmt.Errorf("decrypt profile store: %w", err)
	}
	defer zeroBytes(plain)

	var list []model.VpnProfile
	if err := json.Unmarshal(plain, &list); err != nil {
		return fmt.Errorf("decode profile store: %w", err)
	}
	if list == nil {
		list = []model.VpnProfile{}
	}
	s.profiles = list
	return nil
}

func (s *ProfileStore) saveLocked(list []model.VpnProfile) error {
	plain, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("encode profiles: %w", err)
	}
	defer zeroBytes(plain)

	blob, err := s.encryptBlob(plain)
	if err != nil {
		return fmt.Errorf("encrypt profiles: %w", err)
	}
	return platformAtomicWriteFile(s.filePath, blob)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
