package fleetops

import (
	"errors"
	"slices"
	"testing"
)

func TestDrift(t *testing.T) {
	d := DiffMatrix{}
	auth, bad, days := true, false, 13
	d.Compare("n", ExpectedBaseline{Versions: map[string]string{"xray": "v2.0", "realm": "v2.1"}, Zram: &auth, RealmUDP: 60}, NodeSnapshot{Versions: map[string]string{"xray": "v1.0"}, SSHPort: 22, Password: &auth, MinDays: &days, Integrity: &bad})
	if len(d.Items) != 6 {
		t.Fatal(d)
	}
	for _, i := range d.Items[:4] {
		if i.Severity != "critical" {
			t.Fatal(i)
		}
	}
}

type fake struct {
	calls []string
	probe int
	fail  bool
}

func (f *fake) RunCommand(n string, a ...string) error {
	f.calls = append(f.calls, n+":"+a[2])
	if f.fail && a[2] == "rollback" {
		return errors.New("failed")
	}
	return nil
}
func (f *fake) RunJSON(n string, args ...string) (NodeSnapshot, error) {
	f.calls = append(f.calls, n+":smoke")
	f.probe++
	ok := true
	return NodeSnapshot{Schema: 1, Versions: map[string]string{"realm": "v2.9.6"}, Integrity: &ok, Ports: map[string]bool{"realm": f.probe != 2}}, nil
}
func TestAbort(t *testing.T) {
	for _, code := range []int{12, 13} {
		f := &fake{fail: code == 13}
		r := Canary(f, []string{"b", "a"}, CanaryOptions{First: "a", Core: "realm", Version: "v2.9.7"})
		if r.Code != code || r.Steps[1].Status != "skipped_aborted" || !slices.Contains(f.calls, "a:rollback") || slices.Contains(f.calls, "b:smoke") || slices.Contains(f.calls, "b:set") {
			t.Fatal(r, f.calls)
		}
	}
}

func TestCanaryPreflightAndPreview(t *testing.T) {
	for _, test := range []struct {
		pre    int
		status string
		code   int
	}{{0, "planned", 0}, {1, "preflight_failed", 1}} {
		f := &fake{probe: test.pre}
		r := Canary(f, []string{"b", "a"}, CanaryOptions{First: "a", Only: true, DryRun: true, Core: "realm", Version: "v2.9.7"})
		if r.Code != test.code || r.Steps[0].Status != test.status || !slices.Equal(f.calls, []string{"a:smoke"}) {
			t.Fatal(r, f.calls)
		}
	}
}
