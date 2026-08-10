package skillclient

import (
	"context"
	"path/filepath"
	"testing"
)

func TestGeminiProductsUseDistinctSkillDestinations(t *testing.T) {
	t.Parallel()
	home := filepath.Join("home", "test")
	tests := []struct {
		agent string
		root  string
	}{
		{agent: "gemini-cli", root: filepath.Join(".gemini", "skills")},
		{agent: "antigravity", root: filepath.Join(".gemini", "config", "skills")},
	}
	for _, test := range tests {
		t.Run(test.agent, func(t *testing.T) {
			t.Parallel()
			got, err := Destination(home, test.agent)
			want := filepath.Join(home, test.root, SkillName)
			if err != nil || got != want {
				t.Fatalf("Destination(%q) = %q, %v; want %q", test.agent, got, err, want)
			}
		})
	}
}

func TestGeminiProductInstallWritesBothSkillLocations(t *testing.T) {
	t.Parallel()
	for _, current := range []string{"gemini-cli", "antigravity"} {
		current := current
		t.Run(current, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			manager := Manager{
				ConfigDir:      filepath.Join(root, "config"),
				HomeDir:        filepath.Join(root, "home"),
				CurrentVersion: "dev",
			}
			result, err := manager.Install(context.Background(), InstallOptions{
				CurrentAgent: current,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Installed) != 2 {
				t.Fatalf("installed %d copies, want 2: %#v", len(result.Installed), result.Installed)
			}
			want := map[string]string{
				"gemini-cli":  filepath.Join(root, "home", ".gemini", "skills", SkillName),
				"antigravity": filepath.Join(root, "home", ".gemini", "config", "skills", SkillName),
			}
			for _, item := range result.Installed {
				if item.Path != want[item.Agent] {
					t.Fatalf("installed %#v, want path %q", item, want[item.Agent])
				}
				delete(want, item.Agent)
			}
			if len(want) != 0 {
				t.Fatalf("missing installations: %#v", want)
			}
		})
	}
}
