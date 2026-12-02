package version

import "testing"

func TestRelease(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	for v, want := range map[string]bool{
		"dev":                                 false,
		"":                                    false,
		"1.0.0":                               true,
		"1.0.0-rc.2":                          true,
		"1.0.1-0.20261202061500-abcdef123456": true,
		"1.0.1-0.20261202061500-abcdef123456+dirty": false,
	} {
		Version = v
		if got := Release(); got != want {
			t.Errorf("Release() with Version %q = %v, want %v", v, got, want)
		}
	}
}
