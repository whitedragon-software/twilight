// Package settings holds the user preferences that are not part of the
// WARP identity — currently just the "bypass domestic sites" toggle —
// in their own tiny JSON file (twilight-settings.json) so twilight.json
// stays a pure identity artifact that can be regenerated freely.
package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
)

const FileName = "twilight-settings.json"

// Store is the in-memory view of the settings file.
type Store struct {
	path string

	// BypassCN: hosts on the embedded domestic list connect directly
	// instead of through the tunnel (default: on — it is what makes
	// China-based browsing usable while the tunnel handles the rest).
	bypassCN atomic.Bool
}

type fileData struct {
	BypassCN *bool `json:"bypass_cn"`
}

// Load reads (or creates) the settings file inside dataDir.
func Load(dataDir string) *Store {
	s := &Store{path: filepath.Join(dataDir, FileName)}
	s.bypassCN.Store(true) // default until the file says otherwise
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return s
	}
	var d fileData
	if json.Unmarshal(raw, &d) == nil && d.BypassCN != nil {
		s.bypassCN.Store(*d.BypassCN)
	}
	return s
}

// BypassCN reports the current toggle state.
func (s *Store) BypassCN() bool { return s.bypassCN.Load() }

// SetBypassCN flips the toggle and persists it (best-effort; a failed
// write only means the choice does not survive a restart).
func (s *Store) SetBypassCN(v bool) {
	s.bypassCN.Store(v)
	d := fileData{BypassCN: &v}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_ = os.WriteFile(s.path, raw, 0o600)
}
