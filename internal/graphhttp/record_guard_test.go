package graphhttp

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRecordingNeverSeesWrites: the recorder is a Transport, so New wraps it
// in the read-only guard. A write is refused before it reaches the recorder
// or the network, and nothing is recorded (hard rule 1).
func TestRecordingNeverSeesWrites(t *testing.T) {
	ft := &fakeTransport{}
	dir := filepath.Join(t.TempDir(), "rec")
	c, _ := newTestClient(t, &RecordingTransport{Next: ft, Dir: dir})

	for _, tc := range []struct{ method, url, body string }{
		{http.MethodPost, "https://graph.microsoft.com/beta/deviceManagement/managedDevices/d1/wipe", "{}"},
		{http.MethodPatch, "https://graph.microsoft.com/v1.0/groups/g1", `{"displayName":"x"}`},
		{http.MethodDelete, "https://graph.microsoft.com/v1.0/users/u1", ""},
		{http.MethodPost, "https://graph.microsoft.com/v1.0/$batch", `{"requests":[{"id":"1","method":"POST","url":"/users"}]}`},
	} {
		req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.http.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s %s was allowed", tc.method, tc.url)
		}
	}
	if n := ft.count(); n != 0 {
		t.Errorf("%d requests reached the network", n)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("recording directory exists after only refused writes: %v", err)
	}
}
