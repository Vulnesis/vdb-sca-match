package version

import "testing"

// The same cases as safe_harbour_can_pick in aws-postgres.
func TestCanPickOf(t *testing.T) {
	for _, c := range []struct {
		eco, pkg, v string
		want        bool
	}{
		{"go", "github.com/docker/docker", "0", false},
		{"go", "github.com/docker/docker", "29.3.1", false},
		{"go", "github.com/docker/docker", "v28.5.2+incompatible", true},
		{"go", "github.com/docker/docker", "v1.13.1", true},
		{"go", "github.com/docker/docker", "v1.13", false},
		{"go", "github.com/docker/docker", "v1.4.2-0.20170315180657-43a1bd564b5d", true},
		{"go", "github.com/argoproj/argo-cd/v2", "2.13.9", true},
		{"go", "github.com/argoproj/argo-cd/v2", "1.8.6", false},
		{"go", "github.com/argoproj/argo-cd/v2", "v3.0.0+incompatible", false},
		{"go", "github.com/argoproj/argo-cd/v2/util/oidc", "2.13.9", true},
		{"go", "github.com/aws/aws-sdk-go-v2/service/s3", "v1.70.0", true},
		{"go", "gopkg.in/yaml.v3", "3.0.1", true},
		{"go", "gopkg.in/yaml.v3", "2.2.4", false},
		{"go", "gopkg.in/check.v1", "v0.0.0-20161208181325-20d25e280405", true},
		{"go", "gopkg.in/src-d/go-git.v4", "v4.13.1", true},
		{"go", "gopkg.in/DataDog/dd-trace-go.v1/contrib/http", "v1.60.0", true},
		{"go", "stdlib", "1.22.4", true},
		{"go", "stdlib", "0", false},
		{"go", "crypto/tls", "1.22.4", true},
		{"golang", "github.com/docker/docker", "29.3.1", false},
		{"npm", "github.com/docker/docker", "29.3.1", true},
		{"maven", "org.springframework.cloud:spring-cloud-dependencies", "Hoxton.SR12", true},
		{"maven", "org.springframework.cloud:spring-cloud-dependencies", "Finchley.RELEASE", true},
		{"maven", "com.google.apis:google-api-services-drive", "v3-rev20220815-2.0.0", true},
		{"maven", "org.example:a", "main-118", false},
		{"maven", "org.example:a", "submission", false},
	} {
		if got := CanPickOf(c.eco, c.pkg, c.v); got != c.want {
			t.Errorf("%s %s %s: %v", c.eco, c.pkg, c.v, got)
		}
	}
}

func TestPickOfLeavesOutWhatTheModuleCannotHave(t *testing.T) {
	p := PickOf("go", "github.com/docker/docker", "27.0.1", []Candidate{
		{Version: "0"}, {Version: "27.0.1", Exposed: true}, {Version: "29.3.1"}, {Version: "v28.5.2+incompatible"}, {Version: "v1.13.1"},
	})
	if p.Latest != "v28.5.2+incompatible" || p.Stable != "v28.5.2+incompatible" || p.Parity != "27.0.1" {
		t.Errorf("%+v", p)
	}
}

func TestAPlaceholderIsNeverPicked(t *testing.T) {
	ms := int64(1700000000000)
	if p := Pick("pypi", "", []Candidate{{Version: "0"}, {Version: "1.0.0", Exposed: true}}); p.Latest != "" {
		t.Errorf("%+v", p)
	}
	if p := Pick("pypi", "", []Candidate{{Version: "0", PublishedAtMs: &ms}}); p.Latest != "0" {
		t.Errorf("a real release: %+v", p)
	}
}

func TestTheCommitOfAJenkinsPluginIsNoQualifier(t *testing.T) {
	for v, stable := range map[string]bool{
		"720.v3f6decef43ea_": true, "719.v80e905ef14eb_": true, "1175.1180.v36a_3fb_2dec9c": true, "6.800.v71307ca_b_986b": true, "337.v1b_04ea_4df7c8": true,
		"9.4.43.v20210629": true, "2.4.0-rc1290.v17eb_4b_2d1c56": false, "1.0-ea4": false, "1.0-b2": false,
	} {
		if got := Classify("maven", v).Stable; got != stable {
			t.Errorf("%s: stable %v", v, got)
		}
	}
}

func TestNumbersReleases(t *testing.T) {
	for eco, want := range map[string]bool{"npm": true, "golang": true, "maven": true, "aur": false, "chainguard": false, "wolfi": false, "alpine": false, "github-actions": false, "docker": false} {
		if got := NumbersReleases(eco); got != want {
			t.Errorf("%s: %v", eco, got)
		}
	}
}

func TestAMavenVersionWithALeadingV(t *testing.T) {
	for _, p := range [][2]string{{"v6.4.1.0", "6.9.2.0"}, {"6.4.1.0", "v6.9.2.0"}, {"v1-rev20220404-1.32.1", "v3-rev20220815-2.0.0"}, {"v1.0-rc1", "1.0"}} {
		if c, ok := Order("maven", p[0], p[1]); !ok || c != -1 {
			t.Errorf("%s before %s: %d %v", p[0], p[1], c, ok)
		}
	}
	if c, ok := Order("maven", "v1.2.3", "1.2.3"); !ok || c != 0 {
		t.Errorf("a leading v makes another version: %d %v", c, ok)
	}
	if Classify("maven", "v1.0-rc1").Stable || !Classify("maven", "v1.0").Stable {
		t.Error("a leading v hides what the version is")
	}
}
