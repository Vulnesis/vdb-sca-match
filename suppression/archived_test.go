package suppression

import "testing"

func TestArchivedFindingRepository(t *testing.T) {
	cases := []struct {
		name       string
		f          archivedFinding
		host, full string
	}{
		{"https remote", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["https://codeberg.org/acme/app.git"]`}, "codeberg.org", "acme/app"},
		{"scp remote", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["git@github.com:acme/app.git"]`}, "github.com", "acme/app"},
		{"ssh port is not the forge's", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["ssh://git@git.example.com:2222/acme/app"]`}, "git.example.com", "acme/app"},
		{"https port is", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["https://git.example.com:3000/acme/app"]`}, "git.example.com:3000", "acme/app"},
		{"the remote that names it", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["https://gitlab.com/fork/app","https://github.com/Acme/App"]`}, "github.com", "acme/app"},
		{"no remote names it", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Remotes: `["https://gitlab.com/fork/app"]`}, "", "acme/app"},
		{"CI server", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, CIRepo: "acme/app", CIServer: "https://ghe.example.com"}, "ghe.example.com", "acme/app"},
		{"CI without a server", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, CIRepo: "acme/app"}, "github.com", "acme/app"},
		{"repository key", archivedFinding{findingRow: findingRow{Repo: "codeberg.org/acme/app"}}, "codeberg.org", "acme/app"},
		{"GitLab subgroup", archivedFinding{findingRow: findingRow{Repo: "acme/team/app"}, Remotes: `["https://gitlab.com/acme/team/app.git"]`}, "gitlab.com", "acme/team/app"},
		{"GitHub alert", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, Source: "github"}, "github.com", "acme/app"},
		{"other runs", archivedFinding{findingRow: findingRow{Repo: "acme/app"}, OtherHost: "gitlab.com"}, "gitlab.com", "acme/app"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.f.repository(); got.Host != c.host || got.Name != c.full {
				t.Errorf("repository() = %q %q, want %q %q", got.Host, got.Name, c.host, c.full)
			}
		})
	}
}
