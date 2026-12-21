package svc

import (
	"archive/zip"
	"ipashare/pkg/conf"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateCertKeyAndTokens(t *testing.T) {
	origKey := conf.Server.CertKey
	defer func() { conf.Server.CertKey = origKey }()

	conf.Server.CertKey = "SecretCode123"
	if ValidateCertKey("") || ValidateCertKey("wrong") {
		t.Fatalf("expected invalid keys to be rejected")
	}
	if !ValidateCertKey("SecretCode123") {
		t.Fatalf("expected exact key to pass")
	}

	tok, err := CreateUDIDToken()
	if err != nil || len(tok) != 48 {
		t.Fatalf("unexpected token: %q, err=%v", tok, err)
	}
	if !ConsumeUDIDToken(tok) {
		t.Fatalf("expected first consume to succeed")
	}
	if ConsumeUDIDToken(tok) {
		t.Fatalf("expected replay consume to fail")
	}
}

func TestBuildCertBundleZip(t *testing.T) {
	dir := t.TempDir()
	p12 := filepath.Join(dir, "cert.p12")
	prov := filepath.Join(dir, "profile.mobileprovision")
	zipPath := filepath.Join(dir, "cert-bundle.zip")

	if err := os.WriteFile(p12, []byte("dummy-p12"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prov, []byte("dummy-prov"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := buildCertBundleZip(zipPath, p12, prov, "00008120-TEST", "1"); err != nil {
		t.Fatalf("buildCertBundleZip failed: %v", err)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip failed: %v", err)
	}
	defer zr.Close()

	got := map[string]bool{}
	for _, f := range zr.File {
		got[f.Name] = true
	}
	for _, want := range []string{"cert.p12", "profile.mobileprovision", "README.txt"} {
		if !got[want] {
			t.Fatalf("missing %s in zip bundle", want)
		}
	}
}
