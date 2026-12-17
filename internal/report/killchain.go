package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// killChain walks the top doomsday principal through an attack in four
// steps, each backed by that principal's findings. It reads only the
// analysis; it does not run the fix planner.
type killChain struct {
	Principal string
	Anchor    string
	Steps     []chainStep
}

// chainStep is one step: what the attacker does, what stands in the way
// (Held true means a control holds), and the findings that show it.
type chainStep struct {
	Title string
	Text  string
	Held  bool
	// Advice marks the closing step, which has no status.
	Advice   bool
	Findings []string
}

// Finding IDs that describe each step.
var (
	getInIDs = []string{findings.ReachStandingAdmin, findings.ReachAppOnly, findings.ReachAgent, findings.ReachEscalation,
		findings.ReachAdminMFA, findings.ReachTier0Device, findings.ReachPipeline, findings.ReachPIMNoApproval, findings.ReachDormant}
	reachIDs  = []string{findings.ReachUnprotected, findings.ReachPersonal}
	secondIDs = []string{findings.FourEyesForgedKey}
)

func newKillChain(r findings.Rank, fs []findings.Finding, fleet int) *killChain {
	ids := func(want []string) []string {
		var out []string
		for _, f := range fs {
			if slices.Contains(want, f.ID) && !slices.Contains(out, f.ID) {
				out = append(out, f.ID)
			}
		}
		return out
	}
	c := &killChain{Principal: r.Principal, Anchor: anchor(r.PrincipalID)}

	in := chainStep{Title: "Get in", Findings: ids(getInIDs)}
	if r.PrincipalKind == "User" {
		in.Text = fmt.Sprintf("Take over %s: phish the password or steal a signed-in session.", r.Principal)
	} else {
		in.Text = fmt.Sprintf("Steal a secret or certificate of %s. No sign-in, MFA or PIM stands in the way of an app.", r.Principal)
	}
	if len(in.Findings) == 0 {
		in.Text += " No finding makes this easier than usual."
		in.Held = true
	}

	reach := chainStep{Title: "Reach the fleet", Findings: ids(reachIDs),
		Text: fmt.Sprintf("It can act on %d of %d devices (%s), %d of them personal, with: %s.",
			r.Devices, fleet, percent(r.Devices, fleet), r.Personal, strings.Join(r.Capabilities, ", "))}

	key := chainStep{Title: "Get past the second key", Findings: ids(secondIDs)}
	switch r.Brake {
	case "maa":
		key.Text, key.Held = "A Multi Admin Approval policy covers its top path: another admin must approve.", true
	case "forgeable":
		key.Text = "A Multi Admin Approval policy covers its top path, but it can supply its own approval."
	default:
		key.Text = "Nothing: no Multi Admin Approval policy applies to its top path, so each request runs at once."
	}
	switch r.SecondKey {
	case "forge":
		key.Text += " It can create an account and make it an approver."
	case "add":
		key.Text += " It can add members to an approver group."
	}

	stop := chainStep{Title: "Stop it", Advice: true,
		Text: "exmachina plan lists the fewest changes that remove unprotected reach and proves each one. " +
			"exmachina detections writes an alert for bulk actions by this identity (EXM-D-001)."}
	c.Steps = []chainStep{in, reach, key, stop}
	return c
}
