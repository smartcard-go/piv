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
		{[]string{"cert"}, []string{"get:", "selfsign:"}, nil},
		{[]string{"cert", "get"}, []string{"9a:PIV authentication", "95:retired key management 20", "card-authentication"}, nil},
		{[]string{"key", "sign"}, []string{"9c:digital signature"}, []string{"9d:", "82:"}},
		{[]string{"key", "decrypt"}, []string{"9d:key management", "82:retired key management 1"}, []string{"9a:"}},
		{[]string{"key", "generate"}, []string{"9d:"}, []string{"82:"}},
		{[]string{"object", "show"}, []string{"chuid:5FC102", "discovery:7E"}, nil},
		{[]string{"bio", "export"}, []string{"face:the facial image"}, nil},
		{[]string{"cert", "get", "9a"}, nil, []string{"9a:"}}, // one slot only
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
		{[]string{"piv", "pin", "status", "-r", completionFlag}, "Other card:reader 1"},
		{[]string{"piv", "key", "generate", "--algorithm", completionFlag}, "eccp384:ECC P-384"},
		{[]string{"piv", "key", "sign", "--hash", completionFlag}, "sha3-256:SHA3-256"},
		{[]string{"piv", "cert", "put", "--management-algorithm", completionFlag}, "aes192:AES-192"},
	} {
		var b strings.Builder
		if !completeFlagValue(tc.args, &b) || !strings.Contains(b.String(), tc.want) {
			t.Errorf("%v: %q, want %q", tc.args, b.String(), tc.want)
		}
	}
	if completeFlagValue([]string{"piv", "cert", "get", completionFlag}, &strings.Builder{}) {
		t.Error("a request for an argument was taken for a flag's value")
	}
}
