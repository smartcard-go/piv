// Package version says what a binary was built from, as the toolchain recorded
// it, so that nothing has to be injected at build time.
package version

import (
	"runtime/debug"
	"strings"
	"time"
)

// Info is what the toolchain knows about a build.
type Info struct {
	Module    string    // the module's version, when it was built as one
	Revision  string    // the commit built from
	Time      time.Time // when that commit was made; zero when unknown
	Modified  bool      // the working tree had changes the commit lacks
	GoVersion string
}

// Read is the Info of the running binary.
func Read() Info {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return Info{}
	}
	return From(bi)
}

// From is the Info in bi.
func From(bi *debug.BuildInfo) Info {
	info := Info{GoVersion: bi.GoVersion}
	if v := bi.Main.Version; v != "(devel)" {
		info.Module = v
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			info.Revision = s.Value
		case "vcs.time":
			info.Time, _ = time.Parse(time.RFC3339, s.Value)
		case "vcs.modified":
			info.Modified = s.Value == "true"
		}
	}
	return info
}

// String is the version to show: the module's, or for a build from a checkout
// the commit, marked when the tree was not clean.
func (i Info) String() string {
	switch {
	case i.Module != "":
		return i.Module
	case i.Revision == "":
		return "devel"
	}
	s := "devel+" + i.Revision[:min(12, len(i.Revision))]
	if i.Modified {
		s += "-dirty"
	}
	return s
}

// Long is String with the commit time and the Go version, where known.
func (i Info) Long() string {
	var details []string
	if !i.Time.IsZero() {
		details = append(details, i.Time.UTC().Format(time.RFC3339))
	}
	if i.GoVersion != "" {
		details = append(details, i.GoVersion)
	}
	if len(details) == 0 {
		return i.String()
	}
	return i.String() + " (" + strings.Join(details, ", ") + ")"
}
