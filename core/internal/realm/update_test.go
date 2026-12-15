package realm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/siyep/nowhere-/core/internal/netdl"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "realm" {
		fmt.Println(os.Getenv("REALM_VERSION_OUTPUT"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRealmVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "realm")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(executable, path); err != nil {
		t.Fatal(err)
	}
	want, err := netdl.ParseVersion("v2.9.6")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, output string }{
		{"upstream", "Realm 2.9.6 [brutal][batched-udp][proxy][balance][transport][multi-thread]"},
		{"legacy", "realm 2.9.6"},
		{"bare", "v2.9.6"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("REALM_VERSION_OUTPUT", test.output)
			got, err := realmVersion(context.Background(), path)
			if err != nil || got.Compare(want) != 0 {
				t.Fatalf("realmVersion returned %v, %v, want %v", got, err, want)
			}
		})
	}
}

func TestRealmFloorAndPins(t *testing.T) {
	for _, tc := range []struct {
		tag, pin string
		strict   bool
		want     string
		reject   bool
	}{
		{"", "", false, "", false}, {"v2.9.5", "", false, "", true}, {"v2.9.6-rc1", "", true, "", true},
		{"v2.9.6", "", true, "v2.9.6", false}, {"", "v2.8.0", false, "v2.8.0", false},
		{"v2.10.0", "v2.8.0", false, "", true}, {"v2.10.0", "v2.8.0", true, "v2.10.0", false},
	} {
		got, e := selectTag(tc.tag, tc.pin, tc.strict)
		if got != tc.want || (e != nil) != tc.reject {
			t.Fatal(tc, got, e)
		}
	}
}

func TestReleaseForOldLatest(t *testing.T) {
	var tags []string
	fetch := func(_ context.Context, repo, tag string) (netdl.Release, error) {
		if repo != "zhboner/realm" {
			t.Fatal(repo)
		}
		tags = append(tags, tag)
		if tag == "" {
			tag = "v2.9.5"
		}
		return netdl.Release{Tag: tag}, nil
	}
	got, err := releaseFor(context.Background(), fetch, "")
	if err != nil || got.Tag != minimumTag || len(tags) != 2 || tags[0] != "" || tags[1] != minimumTag {
		t.Fatalf("release %q, requests %q, error %v", got.Tag, tags, err)
	}
}
