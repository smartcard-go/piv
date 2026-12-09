package main

import (
	"strings"
	"testing"
)

func complete(t *testing.T, args ...string) string {
	t.Helper()
	out, err := execute(t, append(args, "--generate-shell-completion")...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

func TestCompletion(t *testing.T) {
	readers(t)
	for _, tc := range []struct {
		args      []string
		want, not []string
	}{
		{[]string{"certificates"}, []string{"export:", "selfsign:"}, nil},
		{[]string{"certificates", "export"}, []string{"9a:PIV authentication", "95:retired key management 20"}, []string{"card-authentication"}},
		{[]string{"keys", "sign"}, []string{"9c:digital signature"}, []string{"9d:", "82:"}},
		{[]string{"keys", "decrypt"}, []string{"9d:key management", "82:retired key management 1"}, []string{"9a:"}},
		{[]string{"keys", "generate"}, []string{"9d:"}, []string{"82:"}},
		{[]string{"objects", "show"}, []string{"chuid:5FC102", "discovery:7E"}, nil},
		{[]string{"biometrics", "export"}, []string{"face:the facial image"}, nil},
		{[]string{"certificates", "export", "9a"}, nil, []string{"9a:"}}, // one slot only
	} {
		out := complete(t, tc.args...)
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: no %q in\n%s", tc.args, w, out)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(out, n) {
				t.Errorf("%v: %q in\n%s", tc.args, n, out)
			}
		}
	}
}

func TestCompletingAFlagsValue(t *testing.T) {
	readers(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"piv", "--reader", completionFlag}, "Reader 0:reader 2"},
		{[]string{"piv", "access", "status", "-r", completionFlag}, "Other card:reader 1"},
		{[]string{"piv", "keys", "generate", "--algorithm", completionFlag}, "eccp384:ECC P-384"},
		{[]string{"piv", "keys", "sign", "--hash", completionFlag}, "sha3-256:SHA3-256"},
		{[]string{"piv", "certificates", "import", "--admin-algorithm", completionFlag}, "aes192:AES-192"},
	} {
		var b strings.Builder
		if !completeFlagValue(tc.args, &b) || !strings.Contains(b.String(), tc.want) {
			t.Errorf("%v: %q, want %q", tc.args, b.String(), tc.want)
		}
	}
	if completeFlagValue([]string{"piv", "certificates", "export", completionFlag}, &strings.Builder{}) {
		t.Error("a request for an argument was taken for a flag's value")
	}
}

// TestZshKeepsTheOrder is zsh's completion script, which offers candidates
// in piv's order, the four slots every card has first, not sorted.
func TestZshKeepsTheOrder(t *testing.T) {
	out, err := execute(t, "completion", "zsh")
	if err != nil || !strings.Contains(out, "_describe -V 'values' opts") {
		t.Errorf("completion zsh: %v\n%s", err, out)
	}
	var b strings.Builder
	app := newApp()
	app.Writer = &b
	if err := app.Run(t.Context(), []string{"piv", "certificates", "show", completionFlag}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "9a:PIV authentication\n9c:digital signature\n9d:key management\n9e:card authentication\n82:") {
		t.Errorf("the slots, in order:\n%s", b.String())
	}
}
