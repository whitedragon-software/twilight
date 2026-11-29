package settings

import "testing"

func TestDefaultsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s := Load(dir)
	if !s.BypassCN() {
		t.Fatal("expected bypass enabled by default")
	}

	// Flip off, reload from disk — the choice must survive a restart.
	s.SetBypassCN(false)
	if s.BypassCN() {
		t.Fatal("expected bypass disabled after SetBypassCN(false)")
	}
	s2 := Load(dir)
	if s2.BypassCN() {
		t.Fatal("expected disabled state persisted to disk")
	}

	// Flip back on.
	s2.SetBypassCN(true)
	if !Load(dir).BypassCN() {
		t.Fatal("expected enabled state persisted to disk")
	}
}

func TestLoadWithoutFile(t *testing.T) {
	s := Load(t.TempDir() + "/does-not-exist")
	if !s.BypassCN() {
		t.Fatal("missing file should fall back to the default (on)")
	}
}
