package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitCreatesFilesWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	code := Run([]string{"init", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init exit = %d, stderr=%s", code, errBuf.String())
	}

	cfgPath := filepath.Join(dir, "lakban.yaml")
	custom := "mode: block\n"
	if err := os.WriteFile(cfgPath, []byte(custom), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = Run([]string{"init", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("second init exit = %d, stderr=%s", code, errBuf.String())
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != custom {
		t.Fatalf("init overwrote existing lakban.yaml: got %q", string(got))
	}
	if !strings.Contains(out.String(), "skipped") {
		t.Fatalf("expected skipped message, got %q", out.String())
	}
}

func TestScanZeroSecretRespectsIgnoresAndSkipsBinary(t *testing.T) {
	dir := t.TempDir()
	secret := "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
	ignoredSecret := "sk-proj-ignored-000000000000000000000000"

	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("ignored.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".lakbanignore"), []byte(ignoredSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "allowlisted.txt"), []byte(ignoredSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "binary.bin"), []byte{0x00, 0x01, 's', 'k'}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package main\nvar k = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := Run([]string{"scan", dir}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("scan exit = %d, want 1; stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), secret) || strings.Contains(out.String(), "abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("scan output leaked raw secret or fragment: %s", out.String())
	}
	if !strings.Contains(out.String(), "app.go:2:") || !strings.Contains(out.String(), "openai-api-key") {
		t.Fatalf("expected finding in app.go:2, got: %s", out.String())
	}
	if strings.Contains(out.String(), "ignored.txt") || strings.Contains(out.String(), "allowlisted.txt") {
		t.Fatalf("expected ignored/allowlisted files to be skipped: %s", out.String())
	}
}

func TestStartValidationC6AndC8(t *testing.T) {
	var out, errBuf bytes.Buffer

	// C8: explicit --config missing must fail.
	code := Run([]string{"start", "--config", filepath.Join(t.TempDir(), "missing.yaml")}, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit for missing --config")
	}

	// C6: non-loopback host without --allow-remote must fail.
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"start", "--host", "0.0.0.0"}, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit for 0.0.0.0 without --allow-remote")
	}
}
