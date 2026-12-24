package version

import "testing"

func TestAPackageURLAsBound(t *testing.T) {
	for _, c := range []struct {
		version, lower, before, upTo string
		in, ok                       bool
	}{
		{"4.2.14", "4.2", "pkg:pypi/django@4.2.15", "", true, true},
		{"4.2.15", "4.2", "pkg:pypi/django@4.2.15", "", false, true},
		{"4.2.15", "4.2", "", "pkg:pypi/django@4.2.15?x=1#y", true, true},
		{"4.1.0", "pkg:pypi/django@4.2", "4.2.15", "", false, true},
		{"4.2.14", "4.2", "pkg:pypi/django", "", false, false},
	} {
		if in, ok := Within("pypi", "", c.version, c.lower, c.before, c.upTo); in != c.in || ok != c.ok {
			t.Errorf("%+v: %v, %v", c, in, ok)
		}
	}
	for in, want := range map[string]string{
		"pkg:npm/%40a/b@1.0.0": "1.0.0", "pkg:npm/@a/b@1.0.0": "1.0.0", "pkg:npm/@a/b": "pkg:npm/@a/b", "pkg:pypi/x@": "pkg:pypi/x@",
		"pkg:pypi/x@1.0%2Blocal": "1.0+local", "1.0.0": "1.0.0", "": "",
	} {
		if got := boundVersion(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
