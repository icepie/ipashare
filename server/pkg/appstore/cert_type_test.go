package appstore

import (
	"ipashare/pkg/conf"
	"testing"
)

func TestCertTypeModes(t *testing.T) {
	orig := conf.Server.CertType
	defer func() { conf.Server.CertType = orig }()

	// Default / IOS_DISTRIBUTION -> Ad Hoc
	for _, val := range []string{"", "IOS_DISTRIBUTION", "ios_distribution"} {
		conf.Server.CertType = val
		if !conf.Server.IsDistribution() {
			t.Fatalf("expected IsDistribution=true for %q", val)
		}
		if got := conf.Server.EffectiveCertType(); got != "IOS_DISTRIBUTION" {
			t.Fatalf("expected IOS_DISTRIBUTION, got %s", got)
		}
		if got := conf.Server.EffectiveProfileType(); got != "IOS_APP_ADHOC" {
			t.Fatalf("expected IOS_APP_ADHOC, got %s", got)
		}
		if got := conf.Server.MaxCertCount(); got != 3 {
			t.Fatalf("expected MaxCertCount=3, got %d", got)
		}
		if !isMatchingCertType("IOS_DISTRIBUTION") || !isMatchingCertType("DISTRIBUTION") {
			t.Fatalf("expected distribution cert types to match")
		}
		if isMatchingCertType("IOS_DEVELOPMENT") || isMatchingCertType("DEVELOPER_ID_APPLICATION") {
			t.Fatalf("expected non-distribution cert types not to match")
		}
	}

	// IOS_DEVELOPMENT -> Development
	for _, val := range []string{"IOS_DEVELOPMENT", "ios_development"} {
		conf.Server.CertType = val
		if conf.Server.IsDistribution() {
			t.Fatalf("expected IsDistribution=false for %q", val)
		}
		if got := conf.Server.EffectiveCertType(); got != "IOS_DEVELOPMENT" {
			t.Fatalf("expected IOS_DEVELOPMENT, got %s", got)
		}
		if got := conf.Server.EffectiveProfileType(); got != "IOS_APP_DEVELOPMENT" {
			t.Fatalf("expected IOS_APP_DEVELOPMENT, got %s", got)
		}
		if got := conf.Server.MaxCertCount(); got != 2 {
			t.Fatalf("expected MaxCertCount=2, got %d", got)
		}
		if !isMatchingCertType("IOS_DEVELOPMENT") || !isMatchingCertType("DEVELOPMENT") {
			t.Fatalf("expected development cert types to match")
		}
		if isMatchingCertType("IOS_DISTRIBUTION") {
			t.Fatalf("expected IOS_DISTRIBUTION not to match development mode")
		}
	}
}
