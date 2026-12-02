package collect

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// largeEntries renders the synthetic large tenant. EXM_SCALE_USERS sets
// its size (default 2,000 users, 10,000 devices, so the benchmark is quick;
// docs/performance.md uses 20,000).
func largeEntries(b *testing.B) []graphhttp.Entry {
	b.Helper()
	s := bluebook.Scale{Users: 2000, DevicesPerUser: 5, Regions: 50}
	if v := os.Getenv("EXM_SCALE_USERS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			b.Fatal(err)
		}
		s.Users = n
	}
	spec, err := bluebook.LargeSpec(s)
	if err != nil {
		b.Fatal(err)
	}
	tn, err := bluebook.Resolve(spec)
	if err != nil {
		b.Fatal(err)
	}
	es, err := tn.Entries()
	if err != nil {
		b.Fatal(err)
	}
	return es
}

// BenchmarkCollectLarge collects the large tenant from replay into a new
// snapshot: the Graph client, every collector and the SQLite writes.
func BenchmarkCollectLarge(b *testing.B) {
	es := largeEntries(b)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, err := store.Create(ctx, filepath.Join(b.TempDir(), "large"+strconv.Itoa(i)+store.Extension))
		if err != nil {
			b.Fatal(err)
		}
		rt, err := graphhttp.NewReplayTransport(es)
		if err != nil {
			b.Fatal(err)
		}
		c, err := graphhttp.New(graphhttp.Options{Transport: rt, Sleep: noSleep})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Run(ctx, Options{Client: c, Sink: st}); err != nil {
			b.Fatal(err)
		}
		if err := st.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
