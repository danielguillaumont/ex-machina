package report

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/model"
)

const schemaFile = "../../schemas/report.v1.json"

// reportSchema compiles schemas/report.v1.json with format assertions on.
func reportSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	f, err := os.Open(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(SchemaID, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(SchemaID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, raw []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

func TestJSONGoldenAndSchema(t *testing.T) {
	schema := reportSchema(t)
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			r := fixtureReport(t, name)
			var b bytes.Buffer
			if err := Render(&b, r, "json", false); err != nil {
				t.Fatal(err)
			}
			if err := validate(t, schema, b.Bytes()); err != nil {
				t.Fatalf("report does not validate against %s: %v", schemaFile, err)
			}
			golden(t, name+".json", b.Bytes())

			var back struct {
				Findings []findings.Finding `json:"findings"`
				Summary  struct {
					Findings   int            `json:"findings"`
					BySeverity map[string]int `json:"bySeverity"`
				} `json:"summary"`
			}
			if err := json.Unmarshal(b.Bytes(), &back); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(back.Findings, r.Findings()) {
				t.Error("findings do not round-trip in report order")
			}
			total := 0
			for _, n := range back.Summary.BySeverity {
				total += n
			}
			if back.Summary.Findings != len(r.Analysis.Findings) || total != back.Summary.Findings {
				t.Errorf("summary %+v for %d findings", back.Summary, len(r.Analysis.Findings))
			}
		})
	}
}

// TestJSONEmptyAnalysis: an analysis with nothing in it still validates,
// with empty lists rather than nulls.
func TestJSONEmptyAnalysis(t *testing.T) {
	r := &Report{Snapshot: Snapshot{Name: "empty.exm.db", Hash: strings.Repeat("0", 64)},
		Analysis: &findings.Analysis{Version: 1, ToolVersion: "dev", Threshold: 10}}
	var b bytes.Buffer
	if err := JSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, reportSchema(t), b.Bytes()); err != nil {
		t.Fatalf("empty report: %v\n%s", err, b.String())
	}
	if bytes.Contains(b.Bytes(), []byte("null")) {
		t.Errorf("null in empty report:\n%s", b.String())
	}
}

// TestSchemaIsStrict: the schema rejects reports with unknown fields or
// values, so a change to the output is a deliberate schema change.
func TestSchemaIsStrict(t *testing.T) {
	schema := reportSchema(t)
	var b bytes.Buffer
	if err := JSON(&b, fixtureReport(t, "bluebook-forged-key")); err != nil {
		t.Fatal(err)
	}
	good := b.String()
	mutations := map[string][2]string{
		"unknown top-level field": {`"notice":`, `"extra": 1, "notice":`},
		"unknown finding field":   {`"detail":`, `"surprise": true, "detail":`},
		"bad severity":            {`"severity": "critical"`, `"severity": "urgent"`},
		"bad capability":          {`"capability": "wipe"`, `"capability": "nuke"`},
		"bad finding ID":          {`"id": "EXM-F-016"`, `"id": "EXM-X-016"`},
		"short hash":              {`"hash": "`, `"hash": "ab`},
		"wrong version":           {`"version": 1`, `"version": 2`},
		"bad brake":               {`"brake": "none"`, `"brake": "maybe"`},
	}
	for name, m := range mutations {
		if !strings.Contains(good, m[0]) {
			t.Fatalf("%s: %q not in the report", name, m[0])
		}
		if err := validate(t, schema, []byte(strings.Replace(good, m[0], m[1], 1))); err == nil {
			t.Errorf("schema accepted: %s", name)
		}
	}
}

// TestSchemaEnumsMatchCode keeps the schema's enums in step with the model
// and catalogs.
func TestSchemaEnumsMatchCode(t *testing.T) {
	raw, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs map[string]struct {
			Enum []string `json:"enum"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	var caps []string
	for _, c := range model.Capabilities {
		caps = append(caps, string(c))
	}
	if got := s.Defs["capability"].Enum; !slices.Equal(got, caps) {
		t.Errorf("schema capabilities %v, model %v", got, caps)
	}
	if got := s.Defs["severity"].Enum; !slices.Equal(got, catalog.Severities) {
		t.Errorf("schema severities %v, catalog %v", got, catalog.Severities)
	}
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	id := regexp.MustCompile(`^EXM-[RF]-[0-9]{3}$`)
	for k := range cat.Findings {
		if !id.MatchString(k) {
			t.Errorf("finding ID %s does not match the schema pattern", k)
		}
	}
}
