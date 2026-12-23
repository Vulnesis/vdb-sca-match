package registry

// Evidence is the authoritative set of CVEAffected ecosystem signals for
// one canonical ecosystem: the registry collectionURL values a processor stamps,
// and the (lowercased) vendor names that denote it. CVEAffected has no ecosystem
// column, so these are the only reliable way to ecosystem-scope a name-based
// match. Keep in sync with vdb-manager's collectionURLToEcosystem / vendorToEcosystem
// (internal/db/ecosystem.go) and the per-source collectionURL constants + GHSA
// ecosystemMap in vdb-manager/scripts/go-processors/cmd/*.
var Evidence = map[string]struct {
	URLs    []string
	Vendors []string
}{
	"npm":       {URLs: []string{"https://registry.npmjs.org", "https://www.npmjs.com"}, Vendors: []string{"npm"}},
	"pypi":      {URLs: []string{"https://pypi.org", "https://pypi.python.org"}, Vendors: []string{"pypi"}},
	"go":        {URLs: []string{"https://pkg.go.dev", "https://golang.org/pkg"}, Vendors: []string{"go"}},
	"maven":     {URLs: []string{"https://repo.maven.apache.org/maven2", "https://search.maven.org"}, Vendors: []string{"maven"}},
	"cargo":     {URLs: []string{"https://crates.io"}, Vendors: []string{"crates.io"}},
	"rubygems":  {URLs: []string{"https://rubygems.org"}, Vendors: []string{"rubygems"}},
	"nuget":     {URLs: []string{"https://www.nuget.org", "https://nuget.org/packages", "https://api.nuget.org/v3/index.json"}, Vendors: []string{"nuget"}},
	"packagist": {URLs: []string{"https://packagist.org", "https://repo.packagist.org"}, Vendors: []string{"packagist"}},
	"pub":       {URLs: []string{"https://pub.dev"}, Vendors: []string{"pub"}},
	"hex":       {URLs: []string{"https://hex.pm", "https://repo.hex.pm"}, Vendors: []string{"hex"}},
	"cran":      {URLs: []string{"https://cran.r-project.org"}, Vendors: []string{"cran"}},
	"julia":     {URLs: []string{"https://juliahub.com", "https://pkg.julialang.org"}, Vendors: []string{"julia"}},
	"swift":     {URLs: []string{"https://swiftpackageindex.com"}, Vendors: []string{"swifturl", "swift"}},
	"conan":     {URLs: []string{"https://conan.io/center"}, Vendors: []string{"conan"}},
	"homebrew":  {URLs: []string{"https://formulae.brew.sh"}, Vendors: []string{"homebrew"}},
	"alpine":    {URLs: []string{"https://pkgs.alpinelinux.org"}, Vendors: []string{"alpine"}},
	// Distributions, for OS packages (DistroEcosystem). Their advisories carry
	// the distribution's own versions, with backported fixes.
	"debian":    {URLs: []string{"https://packages.debian.org", "https://security-tracker.debian.org"}, Vendors: []string{"debian"}},
	"ubuntu":    {URLs: []string{"https://launchpad.net", "https://ubuntu.com/security"}, Vendors: []string{"ubuntu"}},
	"redhat":    {URLs: []string{"https://access.redhat.com", "https://catalog.redhat.com", "https://www.redhat.com"}, Vendors: []string{"red hat", "redhat"}},
	"rocky":     {URLs: []string{"https://errata.rockylinux.org"}, Vendors: []string{"rocky", "rocky linux"}},
	"almalinux": {URLs: []string{"https://errata.almalinux.org"}, Vendors: []string{"almalinux"}},
	"amazon":    {URLs: []string{"https://alas.aws.amazon.com"}, Vendors: []string{"amazon"}},
	"suse":      {URLs: []string{"https://www.suse.com", "https://packagehub.suse.com"}, Vendors: []string{"suse"}},
	"fedora":    {URLs: []string{"https://bodhi.fedoraproject.org"}, Vendors: []string{"fedora"}},
	"wolfi":     {URLs: []string{"https://wolfi.dev", "https://images.chainguard.dev"}, Vendors: []string{"wolfi", "chainguard"}},
	// The Arch Security Tracker (AVG groups). AUR rows are a user repository, not
	// the distribution, and stay under their own vendor.
	"arch": {URLs: []string{"https://security.archlinux.org"}, Vendors: []string{"arch"}},
}
