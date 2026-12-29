// Command peer-versions compares the releases the interop suites pin
// (interop/README.md) with the newest each peer has published, and
// prints what a version bump would change: nothing proposes one on
// GitLab otherwise.
//
// It reads the pins from where the suites keep them:
//
//   - interop/openid-client/package.json and
//     interop/oidc-provider/package.json: every dependency, against the
//     npm registry's "latest";
//   - interop/huskarl/Cargo.toml: the huskarl crates, against crates.io's
//     newest stable release;
//   - interop/keycloak/Dockerfile: the image's tag, against the newest
//     x.y.z tag on quay.io, whose digest it prints for the new pin.
//
// It exits 0 when every pin is the newest release, 2 when one is behind,
// and 1 when a pin or a registry couldn't be read. The peer-versions job
// runs it nightly with the interop suites, and is allowed to fail with
// 2 only: a warning on that pipeline says a bump is waiting.
//
// Usage (from the repository root): go run ./.gitlab/scripts/peer-versions
// (go run reports any failure as 1; the job builds the command first).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// userAgent names this client to the registries; crates.io refuses a
// request without one.
const userAgent = "interop-peer-versions"

// huskarlCrates are the crates of interop/huskarl/Cargo.toml that are
// the peer itself. Its other dependencies are the harness's plumbing,
// and move with the versions huskarl builds against.
var huskarlCrates = []string{"huskarl", "huskarl-crypto-native", "huskarl-reqwest"}

const keycloakRepository = "keycloak/keycloak"

// pin is one pinned release and the newest one published.
type pin struct {
	name   string
	file   string
	pinned string
	latest string
	// note is what else a bump needs, such as an image's new digest.
	note string
}

func (p pin) behind() bool { return newer(p.latest, p.pinned) }

func main() {
	pins, err := readPins(&http.Client{Timeout: 30 * time.Second})
	if err != nil {
		fmt.Fprintln(os.Stderr, "peer-versions:", err)
		os.Exit(1)
	}
	table, status := report(pins)
	fmt.Print(table)
	os.Exit(status)
}

// report is pins as a table, and the exit status: 2 when a pin is
// behind.
func report(pins []pin) (string, int) {
	width := 0
	for _, p := range pins {
		width = max(width, len(p.name))
	}
	var out strings.Builder
	behind := 0
	fmt.Fprintf(&out, "%-*s  %-10s %s\n", width, "interop peer", "pinned", "newest")
	for _, p := range pins {
		line := fmt.Sprintf("%-*s  %-10s %-10s", width, p.name, p.pinned, p.latest)
		if p.behind() {
			behind++
			line += " behind: " + p.file
			if p.note != "" {
				line += " (" + p.note + ")"
			}
		}
		out.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	if behind == 0 {
		out.WriteString("every pin is the newest release\n")
		return out.String(), 0
	}
	fmt.Fprintf(&out, "%d of %d pins are behind. interop/README.md says what a bump updates; its merge request runs the suite against the new release.\n", behind, len(pins))
	return out.String(), 2
}

func readPins(client *http.Client) ([]pin, error) {
	var pins []pin
	for _, file := range []string{"interop/openid-client/package.json", "interop/oidc-provider/package.json"} {
		found, err := npmPins(client, file)
		if err != nil {
			return nil, err
		}
		pins = append(pins, found...)
	}
	crates, err := cratePins(client, "interop/huskarl/Cargo.toml")
	if err != nil {
		return nil, err
	}
	pins = append(pins, crates...)
	image, err := keycloakPin(client, "interop/keycloak/Dockerfile")
	if err != nil {
		return nil, err
	}
	return append(pins, image), nil
}

// npmPins are file's dependencies, each against the npm registry's
// "latest" release.
func npmPins(client *http.Client, file string) ([]pin, error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- one of this repository's own manifests
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	names := make([]string, 0, len(manifest.Dependencies))
	for name := range manifest.Dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	pins := make([]pin, 0, len(names))
	for _, name := range names {
		var latest struct {
			Version string `json:"version"`
		}
		if err := getJSON(client, "https://registry.npmjs.org/"+url.PathEscape(name)+"/latest", &latest); err != nil {
			return nil, fmt.Errorf("npm %s: %w", name, err)
		}
		pins = append(pins, pin{name: name, file: file, pinned: manifest.Dependencies[name], latest: latest.Version})
	}
	return pins, nil
}

// cratePins are huskarlCrates as file pins them ("=x.y.z"), each
// against crates.io's newest stable release.
func cratePins(client *http.Client, file string) ([]pin, error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- this repository's own manifest
	if err != nil {
		return nil, err
	}
	pins := make([]pin, 0, len(huskarlCrates))
	for _, name := range huskarlCrates {
		pinned := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\s*=.*?"=([0-9][^"]*)"`).FindSubmatch(raw)
		if pinned == nil {
			return nil, fmt.Errorf("%s: no exact version for %s", file, name)
		}
		var found struct {
			Crate struct {
				MaxStableVersion string `json:"max_stable_version"`
			} `json:"crate"`
		}
		if err := getJSON(client, "https://crates.io/api/v1/crates/"+url.PathEscape(name), &found); err != nil {
			return nil, fmt.Errorf("crates.io %s: %w", name, err)
		}
		pins = append(pins, pin{name: name, file: file, pinned: string(pinned[1]), latest: found.Crate.MaxStableVersion})
	}
	return pins, nil
}

var (
	keycloakFrom = regexp.MustCompile(`(?m)^FROM quay\.io/` + regexp.QuoteMeta(keycloakRepository) + `:([0-9][^@\s]*)@`)
	releaseTag   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// keycloakPin is the image tag file's FROM line pins, against the
// newest x.y.z tag among the repository's most recent on quay.io.
func keycloakPin(client *http.Client, file string) (pin, error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- this repository's own Dockerfile
	if err != nil {
		return pin{}, err
	}
	pinned := keycloakFrom.FindSubmatch(raw)
	if pinned == nil {
		return pin{}, fmt.Errorf("%s: no quay.io/%s tag pinned by digest", file, keycloakRepository)
	}
	var page struct {
		Tags []struct {
			Name           string `json:"name"`
			ManifestDigest string `json:"manifest_digest"`
		} `json:"tags"`
	}
	if err := getJSON(client, "https://quay.io/api/v1/repository/"+keycloakRepository+"/tag/?limit=100&onlyActiveTags=true", &page); err != nil {
		return pin{}, fmt.Errorf("quay.io %s: %w", keycloakRepository, err)
	}
	out := pin{name: "keycloak", file: file, pinned: string(pinned[1])}
	for _, tag := range page.Tags {
		if releaseTag.MatchString(tag.Name) && (out.latest == "" || newer(tag.Name, out.latest)) {
			out.latest, out.note = tag.Name, tag.ManifestDigest
		}
	}
	if out.latest == "" {
		return pin{}, errors.New("quay.io " + keycloakRepository + ": no x.y.z tag among the most recent")
	}
	return out, nil
}

func getJSON(client *http.Client, target string, into any) error {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", target, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(into)
}

// newer reports whether version a is a later release than b, comparing
// their dotted numbers in order. A part that isn't a number (a
// pre-release suffix, say) counts as 0, so "1.2.0-rc1" isn't newer than
// "1.2.0".
func newer(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		x, y := part(as, i), part(bs, i)
		if x != y {
			return x > y
		}
	}
	return false
}

func part(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	n, err := strconv.Atoi(parts[i])
	if err != nil {
		return 0
	}
	return n
}
