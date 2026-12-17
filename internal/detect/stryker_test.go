package detect

import (
	"testing"
	"time"
)

// TestStrykerReplay replays the reported tempo of the Stryker wipes on
// bluebook-stryker (1:100 scale): one account wipes every device at an even
// pace from 05:00 to 08:00 UTC (glueckkanja, 20 Mar 2026, citing
// BleepingComputer). EXM-D-001 must fire in the first 5-minute bin, before
// 3% of the fleet is gone. An hourly rule could not alert before 06:00.
func TestStrykerReplay(t *testing.T) {
	rs, skipped := rules(t, "bluebook-stryker")
	var bulk *Rule
	for i := range rs {
		if rs[i].ID == "EXM-D-001" {
			bulk = &rs[i]
		}
	}
	if bulk == nil {
		t.Fatalf("no EXM-D-001; skipped %v", skipped)
	}
	snap := fixture(t, "bluebook-stryker")
	actor := ""
	for _, u := range snap.Users {
		if u.UserPrincipalName == "it-admin@stryker.bluebook.test" {
			actor = u.ID
		}
	}
	devices := len(snap.ManagedDevices)
	span := 3 * time.Hour
	var events []Event
	for i, d := range snap.ManagedDevices {
		at := SampleStart.Add(time.Duration(i) * span / time.Duration(devices))
		events = append(events, Event{Time: at, Table: IntuneAudit, Operation: "wipe ManagedDevice", Success: true, ActorID: actor, Targets: []string{d.ID}})
	}
	alerts := bulk.Match(events)
	if len(alerts) == 0 {
		t.Fatal("EXM-D-001 did not fire on the replay")
	}
	first := alerts[0]
	if first.Actor != actor || !first.Start.Equal(SampleStart) {
		t.Errorf("first alert %+v, want %s in the 05:00 bin", first, actor)
	}
	// Devices wiped by the end of the first bin, when the alert can fire.
	gone := 0
	for _, e := range events {
		if e.Time.Before(SampleStart.Add(Window)) {
			gone++
		}
	}
	if share := float64(gone) / float64(devices); share >= 0.03 {
		t.Errorf("%d of %d devices (%.1f%%) gone before the first alert, want under 3%%", gone, devices, share*100)
	}
	// Every bin of the three hours alerts, so a missed alert is not the end.
	if want := int(span / Window); len(alerts) != want {
		t.Errorf("%d alerts, want one per bin: %d", len(alerts), want)
	}
}
