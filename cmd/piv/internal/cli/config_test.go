package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

func assertConfigOutput(t *testing.T, args, wants, nots []string) {
	t.Helper()
	out, err := execute(t, args...)
	if err != nil {
		t.Fatalf("piv %v: %v", args, err)
	}
	for _, want := range wants {
		if !says(out, want) {
			t.Errorf("piv %v missing %q:\n%s", args, want, out)
		}
	}
	for _, not := range nots {
		if says(out, not) {
			t.Errorf("piv %v unexpectedly says %q:\n%s", args, not, out)
		}
	}
}

func TestConfigShowDefaultAndFormats(t *testing.T) {
	assertConfigOutput(t, []string{"config", "show"}, []string{
		"Config file (none)", "Verbose false", "Trace false",
		"Secure false", "Pair false", "Extended false",
	}, []string{"JSON", "Reader", "SM roots", "Insecure SM"})

	// YAML via --config.
	yamlCfg := file(t, "config.yaml", []byte("reader: Reader 0\nverbose: true\ntrace: true\nsecure: true\npair: true\nsm-roots: /tmp/sm.pem\nextended: true\n"))
	assertConfigOutput(t, []string{"--config", yamlCfg, "config", "show"}, []string{
		"Config file " + yamlCfg,
		"Reader Reader 0",
		"Verbose true",
		"Trace true",
		"Secure true",
		"Pair true",
		"SM roots /tmp/sm.pem",
		"Extended true",
	}, []string{"Insecure SM"})

	// TOML via --config (including sm_roots underscore key).
	tomlCfg := file(t, "config.toml", []byte("reader = \"Toml Reader\"\nsecure = true\nsm_roots = \"/tmp/toml-sm.pem\"\n"))
	assertConfigOutput(t, []string{"--config", tomlCfg, "config", "show"}, []string{
		"Config file " + tomlCfg,
		"Reader Toml Reader",
		"Verbose false",
		"Secure true",
		"SM roots /tmp/toml-sm.pem",
		"Extended false",
	}, nil)

	// JSON config file via PIV_CONFIG env var.
	jsonCfg := file(t, "config.json", []byte(`{"reader":"JSON Reader","extended":true,"sm-roots":"/tmp/json-sm.pem"}`))
	t.Setenv("PIV_CONFIG", jsonCfg)
	assertConfigOutput(t, []string{"config", "show"}, []string{
		"Config file " + jsonCfg,
		"Reader JSON Reader",
		"Secure false",
		"SM roots /tmp/json-sm.pem",
		"Extended true",
	}, nil)
}

func TestConfigAutoDiscoveryAndPrecedence(t *testing.T) {
	xdg := t.TempDir()
	cfgDir := filepath.Join(xdg, "piv")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	autoPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(autoPath, []byte("reader: Empty\nsecure: true\nextended: true\nverbose: true\nsm-roots: /cfg/roots.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)

	// 1. Auto-discovered config file applies when no env or CLI flag is set.
	assertConfigOutput(t, []string{"config", "show"}, []string{
		"Config file " + autoPath,
		"Reader Empty",
		"Verbose true",
		"Secure true",
		"SM roots /cfg/roots.pem",
		"Extended true",
	}, nil)

	// 2. Environment variables override config file.
	t.Setenv("PIV_READER", "Other card")
	t.Setenv("PIV_SECURE", "false")
	t.Setenv("PIV_SM_ROOTS", "/env/roots.pem")
	assertConfigOutput(t, []string{"config", "show"}, []string{
		"Config file " + autoPath,
		"Reader Other card",
		"Verbose true",
		"Secure false",
		"SM roots /env/roots.pem",
		"Extended true",
	}, nil)

	// 3. Explicit CLI flags override both environment variables and config file.
	assertConfigOutput(t, []string{"--reader", "Reader 0", "--secure=true", "--verbose=false", "--sm-roots", "/cli/roots.pem", "config", "show"}, []string{
		"Config file " + autoPath,
		"Reader Reader 0",
		"Verbose false",
		"Secure true",
		"SM roots /cli/roots.pem",
		"Extended true",
	}, nil)

	// 4. Config reader is applied to actual card commands.
	readers(t)
	cfgForCard := file(t, "card.yaml", []byte("reader: Reader 0\n"))
	for _, env := range []string{"PIV_READER", "PIV_SECURE", "PIV_SM_ROOTS"} {
		t.Setenv(env, "")
		_ = os.Unsetenv(env)
	}
	if _, err := execute(t, "--config", cfgForCard, "access", "status"); err != nil {
		t.Errorf("access status via config reader: %v", err)
	}
}

func TestConfigRejectsSecrets(t *testing.T) {
	const secretVal = "s3cr3t-value-123456"
	secretKeys := []string{
		"pin", "puk", "admin_key", "admin-key", "management_key", "management-key",
		"piv_pin", "piv-pin", "piv_puk", "piv-puk",
		"piv_admin_key", "piv-admin-key", "piv_management_key", "piv-management-key",
		"private_key", "private-key",
		"card_auth_key", "card-auth-key", "piv_card_auth_key", "piv-card-auth-key",
		"pairing_code", "pairing-code", "piv_pairing_code", "piv-pairing-code",
		"new_pin", "new-pin", "piv_new_pin", "piv-new-pin",
		"new_puk", "new-puk", "piv_new_puk", "piv-new-puk",
	}
	for _, key := range secretKeys {
		cfg := file(t, key+".yaml", []byte(key+": \""+secretVal+"\"\n"))
		out, err := execute(t, "--config", cfg, "config", "show")
		if clierr.ExitCode(err) != clierr.ExitUsage {
			t.Errorf("secret key %q: err = %v (exit %d), want ExitUsage", key, err, clierr.ExitCode(err))
		}
		if err != nil && !strings.Contains(err.Error(), "must not contain secret key") {
			t.Errorf("secret key %q: unexpected message %q", key, err.Error())
		}
		if strings.Contains(out, secretVal) || (err != nil && strings.Contains(err.Error(), secretVal)) {
			t.Errorf("secret key %q leaked secret value in output/error", key)
		}
	}

	// Missing explicit --config file returns ExitUsage.
	if _, err := execute(t, "--config", filepath.Join(t.TempDir(), "missing.yaml"), "config", "show"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("missing config: %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
	}
}

func TestConfigIgnoresInsecureSMAndSkipsCompletion(t *testing.T) {
	// insecure-sm / insecure_sm in config file (or env) MUST be ignored.
	insecureCfg := file(t, "insecure.yaml", []byte("insecure-sm: true\ninsecure_sm: true\n"))
	t.Setenv("PIV_INSECURE_SM", "true")
	a, buf := newTestApp()
	out, err := executeApp(t, a, buf, "--config", insecureCfg, "config", "show")
	if err != nil {
		t.Fatalf("insecure-sm config show: %v", err)
	}
	if says(out, "Insecure SM") || a.InsecureSM || a.Session.Config.InsecureSM {
		t.Errorf("insecure-sm was loaded from config/env: app=%v session=%v\n%s", a.InsecureSM, a.Session.Config.InsecureSM, out)
	}

	// Explicit --insecure-sm CLI flag works and is reflected in session.
	a, buf = newTestApp()
	out, err = executeApp(t, a, buf, "--config", insecureCfg, "--insecure-sm", "config", "show")
	if err != nil {
		t.Fatalf("--insecure-sm config show: %v", err)
	}
	if !says(out, "Insecure SM true") || !a.InsecureSM || !a.Session.Config.InsecureSM {
		t.Errorf("--insecure-sm CLI flag not applied: app=%v session=%v\n%s", a.InsecureSM, a.Session.Config.InsecureSM, out)
	}

	// Built-in completion commands must still work even with a missing PIV_CONFIG.
	t.Setenv("PIV_CONFIG", filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if out, err := execute(t, "__complete", "info", ""); err != nil || !strings.Contains(out, ":4") {
		t.Errorf("__complete with missing PIV_CONFIG = %q, %v", out, err)
	}
	if _, err := execute(t, "completion", "bash"); err != nil {
		t.Errorf("completion bash with missing PIV_CONFIG: %v", err)
	}
}
