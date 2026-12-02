package watch

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/danielguillaumont/ex-machina/catalogs"
)

func embedded(t *testing.T) *Catalog {
	t.Helper()
	sub, err := fs.Sub(catalogs.WatchFS, "watch")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(sub)
	if err != nil {
		t.Fatalf("load embedded watch catalog: %v", err)
	}
	return c
}

func TestEmbeddedCatalogLoads(t *testing.T) {
	c := embedded(t)
	if len(c.Rules) < 6 {
		t.Fatalf("got %d rules, want at least 6", len(c.Rules))
	}
	stages := map[Stage]bool{}
	for _, r := range c.Rules {
		stages[r.Stage] = true
	}
	for _, s := range Stages {
		if !stages[s] {
			t.Errorf("no rule for stage %s", s)
		}
	}
}

func TestReadEventsRejects(t *testing.T) {
	for name, line := range map[string]string{
		"unknown key":   `{"time":"2026-11-30T10:00:00Z","log":"intune_audit","action":"device.wipe","actor":"a","extra":1}`,
		"no time":       `{"log":"intune_audit","action":"device.wipe","actor":"a"}`,
		"unknown log":   `{"time":"2026-11-30T10:00:00Z","log":"syslog","action":"device.wipe","actor":"a"}`,
		"no action":     `{"time":"2026-11-30T10:00:00Z","log":"intune_audit","actor":"a"}`,
		"no actor":      `{"time":"2026-11-30T10:00:00Z","log":"intune_audit","action":"device.wipe"}`,
		"two values":    `{"time":"2026-11-30T10:00:00Z","log":"intune_audit","action":"device.wipe","actor":"a"} {}`,
		"not json":      `time=now`,
		"bad timestamp": `{"time":"yesterday","log":"intune_audit","action":"device.wipe","actor":"a"}`,
	} {
		if _, err := ReadEvents(strings.NewReader("\n" + line + "\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%s: got %v, want an error on line 2", name, err)
		}
	}
}

const vocab = `version: 1
actions:
  - { action: device.wipe, log: intune_audit, description: wipe, raw: [], source: null, verified: null }
`

const goodRule = `id: EXM-W-001
title: t
stage: impact
severity: high
log: intune_audit
description: d
where:
  - { field: action, op: equals, value: device.wipe }
references:
  - { title: r, url: "https://example.test/r", date: "2026-12-02" }
replays: { fires: [a], quiet: [benign-b] }
`

func load(rule string) error {
	_, err := Load(fstest.MapFS{
		"vocabulary.yaml":      {Data: []byte(vocab)},
		"rules/EXM-W-001.yaml": {Data: []byte(rule)},
	})
	return err
}

func TestLoadRejects(t *testing.T) {
	if err := load(goodRule); err != nil {
		t.Fatalf("good rule: %v", err)
	}
	for name, tc := range map[string]struct{ from, to, want string }{
		"bad id":           {"id: EXM-W-001", "id: W-1", "must look like"},
		"unknown key":      {"title: t", "title: t\nauthor: x", "not found"},
		"unknown stage":    {"stage: impact", "stage: boom", "unknown stage"},
		"unknown severity": {"severity: high", "severity: info", "unknown severity"},
		"unknown action":   {"value: device.wipe", "value: device.explode", "not in the vocabulary"},
		"no action filter": {"field: action, op: equals, value: device.wipe", "field: actor, op: equals, value: x", "action condition"},
		"negative only":    {"op: equals, value: device.wipe", "op: not_equals, value: device.wipe", "action condition"},
		"prefix on action": {"op: equals, value: device.wipe", "op: prefix, value: device.wipe", "action supports"},
		"unknown field":    {"field: action", "field: shade", "unknown field"},
		"value and list":   {"value: device.wipe", "value: device.wipe, list: x", "value only"},
		"http reference":   {"https://example.test/r", "http://example.test/r", "https"},
		"undated ref":      {`date: "2026-12-02"`, `date: "today"`, "YYYY-MM-DD"},
		"no quiet replay":  {"quiet: [benign-b]", "quiet: []", "keeps it quiet"},
		"both lists":       {"quiet: [benign-b]", "quiet: [a]", "both fires and quiet"},
		"threshold of 1":   {"replays:", "threshold: { count: 1, window: 10m, by: actor }\nreplays:", "at least 2"},
		"bad window":       {"replays:", "threshold: { count: 2, window: soon, by: actor }\nreplays:", "duration"},
		"bad by":           {"replays:", "threshold: { count: 2, window: 1m, by: shade }\nreplays:", "must be one of"},
		"by optional":      {"replays:", "threshold: { count: 2, window: 1m, by: target }\nreplays:", "must be one of"},
		"bad prop name":    {"field: action", `field: "props.x//"`, "unknown field"},
		"prop with space":  {"field: action", `field: "props.a b"`, "unknown field"},
		"wrong file name":  {"id: EXM-W-001", "id: EXM-W-002", "file name"},
	} {
		rule := strings.Replace(goodRule, tc.from, tc.to, 1)
		if rule == goodRule {
			t.Fatalf("%s: replacement %q not found", name, tc.from)
		}
		if err := load(rule); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

func TestVocabularyNeedsSourcesForRawNames(t *testing.T) {
	bad := strings.Replace(vocab, "raw: [], source: null", `raw: ["wipe ManagedDevice"], source: null`, 1)
	_, err := Load(fstest.MapFS{"vocabulary.yaml": {Data: []byte(bad)}, "rules/EXM-W-001.yaml": {Data: []byte(goodRule)}})
	if err == nil || !strings.Contains(err.Error(), "need a source") {
		t.Fatalf("got %v, want a missing-source error", err)
	}
	dup := strings.Replace(vocab, "raw: [], source: null", `raw: [x, x], source: "https://example.test/s"`, 1)
	_, err = Load(fstest.MapFS{"vocabulary.yaml": {Data: []byte(dup)}, "rules/EXM-W-001.yaml": {Data: []byte(goodRule)}})
	if err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Fatalf("got %v, want a duplicate raw name error", err)
	}
}
