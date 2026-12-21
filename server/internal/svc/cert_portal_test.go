package svc

import (
	"archive/zip"
	"ipashare/internal/model"
	"ipashare/pkg/conf"
	"os"
	"path/filepath"
	"testing"
)

type mockKeyStore struct {
	keys map[string]*model.Key
}

func (m *mockKeyStore) Create(k *model.Key) error {
	m.keys[k.AuthKey] = k
	return nil
}
func (m *mockKeyStore) Query(authKey string) (*model.Key, error) {
	k, ok := m.keys[authKey]
	if !ok {
		return nil, os.ErrNotExist
	}
	cp := *k
	return &cp, nil
}
func (m *mockKeyStore) List(content string, page, pageSize *int) ([]model.Key, int64, error) {
	return nil, 0, nil
}
func (m *mockKeyStore) UpdateNum(username string, num int) error {
	for _, k := range m.keys {
		if k.Username == username {
			k.Num = num
		}
	}
	return nil
}
func (m *mockKeyStore) SubNum(username string) error {
	for _, k := range m.keys {
		if k.Username == username {
			k.Num--
		}
	}
	return nil
}
func (m *mockKeyStore) Del(username string) error { return nil }

func TestValidateCertKeyAndTokens(t *testing.T) {
	origKey := conf.Server.CertKey
	defer func() { conf.Server.CertKey = origKey }()

	// Empty static key should NOT allow bypass
	conf.Server.CertKey = ""
	if ValidateStaticCertKey("") || ValidateStaticCertKey("anything") {
		t.Fatalf("empty SERVER_CERTKEY must not pass static validation")
	}

	// Parse credentials helper
	u, p := ParseCertCredentials("", "", "alice:pass123")
	if u != "alice" || p != "pass123" {
		t.Fatalf("unexpected parse: u=%q p=%q", u, p)
	}

	// Managed single-use key lifecycle: verify -> reserve -> exhausted -> refund
	ks := &mockKeyStore{keys: map[string]*model.Key{}}
	authKey := makeBasicAuthKey("alice", "one-time-pw")
	_ = ks.Create(&model.Key{Username: "alice", Password: "one-time-pw", AuthKey: authKey, Num: 1})

	cp := &CertPortal{Service: Service{store: &model.Store{Key: ks}}}
	if _, _, err := cp.VerifyManagedKey("alice", "wrong"); err == nil {
		t.Fatalf("expected wrong password to fail")
	}
	k, ak, err := cp.VerifyManagedKey("alice", "one-time-pw")
	if err != nil || k.Username != "alice" || ak != authKey {
		t.Fatalf("expected valid key, got err=%v", err)
	}

	// Reserve consumes the single use
	if _, err := cp.ReserveManagedKey(authKey); err != nil {
		t.Fatalf("first reserve should succeed: %v", err)
	}
	// Second reserve or verify must fail (num == 0)
	if _, err := cp.ReserveManagedKey(authKey); err == nil {
		t.Fatalf("second reserve must fail when exhausted")
	}
	if _, _, err := cp.VerifyManagedKey("alice", "one-time-pw"); err == nil {
		t.Fatalf("verify must fail when num == 0")
	}

	// Refund restores 1 use
	cp.RefundManagedKey(authKey)
	if _, _, err := cp.VerifyManagedKey("alice", "one-time-pw"); err != nil {
		t.Fatalf("expected verify to pass after refund: %v", err)
	}

	// One-time UDID callback token replay protection
	tok, err := CreateUDIDToken(authKey, "alice", false)
	if err != nil || len(tok) != 48 {
		t.Fatalf("unexpected token: %q, err=%v", tok, err)
	}
	entry, ok := ConsumeUDIDToken(tok)
	if !ok || entry.KeyUsername != "alice" || entry.IsStaticKey {
		t.Fatalf("expected first consume to succeed with alice")
	}
	if _, ok := ConsumeUDIDToken(tok); ok {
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
