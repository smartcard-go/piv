package version

import (
	"runtime/debug"
	"testing"
	"time"
)

func build(module string, settings ...string) *debug.BuildInfo {
	bi := &debug.BuildInfo{GoVersion: "go1.27", Main: debug.Module{Version: module}}
	for i := 0; i < len(settings); i += 2 {
		bi.Settings = append(bi.Settings, debug.BuildSetting{Key: settings[i], Value: settings[i+1]})
	}
	return bi
}

func TestString(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	for name, tc := range map[string]struct {
		bi   *debug.BuildInfo
		want string
	}{
		"a module version":    {build("v1.2.3", "vcs.revision", rev), "v1.2.3"},
		"a clean checkout":    {build("(devel)", "vcs.revision", rev, "vcs.modified", "false"), "devel+0123456789ab"},
		"a modified checkout": {build("(devel)", "vcs.revision", rev, "vcs.modified", "true"), "devel+0123456789ab-dirty"},
		"no version control":  {build("(devel)"), "devel"},
		"a short revision":    {build("", "vcs.revision", "abc"), "devel+abc"},
		"an empty module":     {build(""), "devel"},
		"a pseudo-version":    {build("v0.0.0-20260102030405-0123456789ab+dirty"), "v0.0.0-20260102030405-0123456789ab+dirty"},
	} {
		if got := From(tc.bi).String(); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestLong(t *testing.T) {
	bi := build("(devel)", "vcs.revision", "abc", "vcs.time", "2026-01-02T03:04:05Z")
	info := From(bi)
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !info.Time.Equal(want) {
		t.Errorf("Time = %v, want %v", info.Time, want)
	}
	if got, want := info.Long(), "devel+abc (2026-01-02T03:04:05Z, go1.27)"; got != want {
		t.Errorf("Long = %q, want %q", got, want)
	}
	if got := (Info{}).Long(); got != "devel" {
		t.Errorf("Long of nothing = %q", got)
	}
	if got := From(build("(devel)", "vcs.time", "garbage")).Time; !got.IsZero() {
		t.Errorf("an unreadable time became %v", got)
	}
}

func TestReadNeverIsEmpty(t *testing.T) {
	if Read().String() == "" {
		t.Error("the version of a test binary is empty")
	}
}
