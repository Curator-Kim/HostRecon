package secret_test

import (
	"os"
	"path/filepath"
	"testing"

	"hostrecon/internal/secret"
)

func TestExtractConfigValues(t *testing.T) {
	data := []byte(`# comment
db_password = "s3cr3t-value"
api_key: abcdef123456
username = alice
token=xyz
empty_password =
placeholder_token = changeme
export AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE
url = postgres://bob:hunter2@db.example/app
`)
	got := secret.Extract(data, secret.DefaultOptions())
	byKey := map[string]string{}
	for _, f := range got {
		byKey[f.Key+"|"+f.Kind] = f.Value
	}
	if byKey["db_password|config_value"] != "s3cr3t-value" {
		t.Fatalf("db_password missing: %#v", got)
	}
	if byKey["api_key|config_value"] != "abcdef123456" {
		t.Fatalf("api_key missing: %#v", got)
	}
	if byKey["token|config_value"] != "xyz" {
		t.Fatalf("token missing: %#v", got)
	}
	if byKey["AWS_SECRET_ACCESS_KEY|config_value"] != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("env-style key missing: %#v", got)
	}
	if byKey["userinfo|url_userinfo"] != "hunter2" {
		t.Fatalf("url userinfo missing: %#v", got)
	}
	for _, f := range got {
		if f.Key == "username" || f.Key == "empty_password" || f.Key == "placeholder_token" {
			t.Fatalf("unexpected finding: %#v", f)
		}
	}
}

func TestExtractJSONXMLAndPrivateKey(t *testing.T) {
	data := []byte(`{
  "client_secret": "json-secret",
  "name": "visible"
}
<password>xml-pass</password>
private_key = -----BEGIN PRIVATE KEY-----
`)
	got := secret.Extract(data, secret.DefaultOptions())
	found := map[string]bool{}
	for _, f := range got {
		found[f.Kind+":"+f.Key] = true
	}
	if !found["config_value:client_secret"] || !found["config_value:password"] || !found["private_key_block:private_key"] {
		t.Fatalf("findings=%#v", got)
	}
}

func TestExtractFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(target, []byte("password=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := secret.ExtractFile(link, secret.DefaultOptions()); err == nil {
		t.Fatal("symlink was read")
	}
	if _, err := secret.ExtractFile(target, secret.DefaultOptions()); err != nil {
		t.Fatal(err)
	}
}

func TestExtractBoundsValue(t *testing.T) {
	opts := secret.DefaultOptions()
	opts.MaxValueLen = 4
	got := secret.Extract([]byte("password=abcdefghij\n"), opts)
	if len(got) != 1 || got[0].Value != "abcd" || !got[0].Truncated {
		t.Fatalf("bounds=%#v", got)
	}
}

func TestSensitiveNames(t *testing.T) {
	for _, k := range []string{"password", "DB_PASSWORD", "api_key", "client-secret", "AWS_SECRET_ACCESS_KEY", "signing_key"} {
		if !secret.SensitiveKey(k) {
			t.Fatalf("%s should be sensitive", k)
		}
	}
	for _, k := range []string{"username", "hostname", "port", "keyboard_layout", "PWD"} {
		if secret.SensitiveKey(k) {
			t.Fatalf("%s should not be sensitive", k)
		}
	}
	if !secret.SensitiveEnvName("GITHUB_TOKEN") || secret.SensitiveEnvName("HOME") {
		t.Fatal("env sensitivity mismatch")
	}
}

func TestEnvValueMasking(t *testing.T) {
	v, truncated, masked := secret.EnvValue("topsecret", true, false, 4)
	if v != nil || !truncated || !masked {
		t.Fatalf("masking failed: %v %v %v", v, truncated, masked)
	}
	v, _, masked = secret.EnvValue("topsecret", true, true, 64)
	if v == nil || *v != "topsecret" || masked {
		t.Fatalf("reveal failed")
	}
}

func TestCredentialLikeFiltersLiterals(t *testing.T) {
	if secret.CredentialLike("api_key", "true") {
		t.Fatal("boolean literal treated as credential")
	}
	if secret.CredentialLike("client_secret", "/etc/app/client-secret") {
		t.Fatal("path-like literal treated as credential")
	}
	if !secret.CredentialLike("client_secret", "a9f8e7d6c5b4") {
		t.Fatal("real credential rejected")
	}
}

func TestExtractLimitsAndDedup(t *testing.T) {
	data := []byte("token=abc\ntoken=abc\npassword=def\n")
	opts := secret.DefaultOptions()
	got := secret.Extract(data, opts)
	if len(got) != 2 {
		t.Fatalf("dedupe failed: %#v", got)
	}
}

func TestExtractFileNonRegular(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "dir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := secret.ExtractFile(sub, secret.DefaultOptions()); err == nil {
		t.Fatal("directory accepted")
	}
}
