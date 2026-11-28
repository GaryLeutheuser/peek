package mcpserver

import (
	"strings"
	"testing"

	"github.com/GaryLeutheuser/peek/internal/identity"
)

func TestDescribeScreens(t *testing.T) {
	peers := []identity.Peer{
		{Name: "fedora", OS: "linux", Role: identity.RoleSharer},
		{Name: "BigSquirrel", OS: "windows", Role: identity.RoleSharer},
		{Name: "old", Role: identity.RoleSharer},
		{Name: "laptop", OS: "darwin", Role: identity.RoleViewer}, // can see us; not a screen we can see
	}
	got := describeScreens(peers)
	for _, want := range []string{"fedora (Linux)", "BigSquirrel (Windows)", "old", "whichever one is online"} {
		if !strings.Contains(got, want) {
			t.Errorf("description missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "laptop") {
		t.Errorf("viewer should not be listed as a screen:\n%s", got)
	}
	if got := describeScreens(peers[:1]); !strings.Contains(got, "Paired screen: fedora (Linux).") {
		t.Errorf("single: %s", got)
	}
}
