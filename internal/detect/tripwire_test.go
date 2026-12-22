package detect

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestTripwiresForgedKey(t *testing.T) {
	tn, err := bluebook.Load(filepath.Join("..", "..", "fixtures", "bluebook-forged-key"))
	if err != nil {
		t.Fatal(err)
	}
	ts := Tripwires(tn.Snapshot(), mustCatalog(t), Options{})
	var got []string
	for _, w := range ts {
		got = append(got, w.Name+"|"+w.Kind+"|"+strings.Join(w.Rules, "+"))
		if w.Identities < 1 || w.Devices < 1 || len(w.Examples) == 0 || w.Rules == nil || w.ID == "" {
			t.Errorf("tripwire %+v", w)
		}
	}
	// Worked out by hand: Autopatch holds Intune Administrator and nathan
	// can take Autopatch over; hal wipes through Ops-Wipe and the custom
	// Intune role, and nathan can reset hal. Microsoft Graph, the resource
	// of an app permission, is not a tripwire.
	want := []string{
		"Intune Administrator|entra_role|EXM-D-008",
		"BlueBook Remote Wipe|intune_role|",
		"Ops-Wipe|group|EXM-D-007",
		"BlueBook Autopatch|app|EXM-D-006",
		"Global Administrator|entra_role|EXM-D-008",
		"hal@forged.bluebook.test|user|",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("tripwires:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if ts[0].Identities != 2 || ts[0].Devices != 100 {
		t.Errorf("top tripwire %+v", ts[0])
	}
	if got := Tripwires(&store.Snapshot{}, mustCatalog(t), Options{}); len(got) != 0 {
		t.Errorf("empty tenant: %v", got)
	}
}
