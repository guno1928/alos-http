//go:build linux && amd64

package core

import "testing"

func TestCertStoreLookupMatchesWildcardEntry(t *testing.T) {
	store := NewCertStore()
	fallback := &CertEntry{Domain: "default.test"}
	wildcard := &CertEntry{Domain: "*.example.com"}
	exact := &CertEntry{Domain: "api.example.com"}
	store.AddCert(fallback)
	store.AddCert(wildcard)
	store.AddCert(exact)
	cases := map[string]*CertEntry{
		"api.example.com":  exact,
		"www.example.com":  wildcard,
		"WWW.Example.com.": wildcard,
		"a.b.example.com":  fallback,
		"example.com":      fallback,
		"unknown.test":     fallback,
		"":                 fallback,
	}
	for name, want := range cases {
		if got := store.Lookup(name); got != want {
			t.Errorf("Lookup(%q) = %q, want %q", name, got.Domain, want.Domain)
		}
	}
}
