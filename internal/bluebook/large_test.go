package bluebook

import "testing"

// TestLargeSpecSmallScale resolves and renders the large tenant at a small
// scale, so the generator is tested on every run without the cost of the
// full 100,000 devices (CI's scale job runs that).
func TestLargeSpecSmallScale(t *testing.T) {
	s := Scale{Users: 100, DevicesPerUser: 3, Regions: 5}
	sp, err := LargeSpec(s)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := Resolve(sp)
	if err != nil {
		t.Fatal(err)
	}
	if len(tn.Devices) != s.Devices() {
		t.Errorf("%d devices, want %d", len(tn.Devices), s.Devices())
	}
	if _, err := tn.Render(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Scale{{}, {Users: 101, DevicesPerUser: 1, Regions: 5}, {Users: 10, DevicesPerUser: 27, Regions: 1}} {
		if _, err := LargeSpec(bad); err == nil {
			t.Errorf("LargeSpec(%+v) = nil error", bad)
		}
	}
}
