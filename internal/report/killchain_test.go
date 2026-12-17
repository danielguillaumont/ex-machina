package report

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

func TestKillChain(t *testing.T) {
	open := newKillChain(findings.Rank{Principal: "app", PrincipalID: "a", PrincipalKind: "ServicePrincipal", Devices: 10, Personal: 2,
		Capabilities: []string{"wipe"}, Brake: "none", SecondKey: "forge"},
		[]findings.Finding{{ID: findings.ReachAppOnly}, {ID: findings.ReachUnprotected}, {ID: findings.ReachUnprotected}}, 20)
	if len(open.Steps) != 4 {
		t.Fatalf("%d steps", len(open.Steps))
	}
	in, reach, key, stop := open.Steps[0], open.Steps[1], open.Steps[2], open.Steps[3]
	if in.Held || !strings.Contains(in.Text, "secret or certificate") || strings.Join(in.Findings, ",") != findings.ReachAppOnly {
		t.Errorf("get in: %+v", in)
	}
	if strings.Join(reach.Findings, ",") != findings.ReachUnprotected || !strings.Contains(reach.Text, "10 of 20 devices (50%), 2 of them personal") {
		t.Errorf("reach: %+v", reach)
	}
	if key.Held || !strings.Contains(key.Text, "create an account") {
		t.Errorf("second key: %+v", key)
	}
	if !stop.Advice {
		t.Errorf("stop: %+v", stop)
	}

	held := newKillChain(findings.Rank{Principal: "ann", PrincipalKind: "User", Brake: "maa"}, nil, 20)
	if !held.Steps[0].Held || !held.Steps[2].Held || !strings.Contains(held.Steps[0].Text, "Take over ann") {
		t.Errorf("held chain: %+v", held.Steps)
	}
}
