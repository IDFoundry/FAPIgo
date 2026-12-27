package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckServable: a version is released only if the go command would
// serve it from the module's path: x.y.z, and a major version of 2 or
// more only from a path that ends in it.
func TestCheckServable(t *testing.T) {
	const module = "go.idfoundry.dev/fapigo"
	for _, version := range []string{"0.103.0", "1.0.0", "1.24.3"} {
		if err := checkServable(module, version); err != nil {
			t.Errorf("checkServable(%s, %s) = %v, want it released", module, version, err)
		}
	}
	for _, version := range []string{"2.0.0", "3.1.4", "10.0.0"} {
		err := checkServable(module, version)
		if err == nil || !strings.Contains(err.Error(), "only from a module path ending in /v"+version[:strings.Index(version, ".")]) {
			t.Errorf("checkServable(%s, %s) = %v, want it refused for its module path", module, version, err)
		}
	}
	if err := checkServable(module+"/v2", "2.3.0"); err != nil {
		t.Errorf("checkServable(/v2 module, 2.3.0) = %v, want it released", err)
	}
	if err := checkServable(module+"/v2", "3.0.0"); err == nil {
		t.Error("checkServable(/v2 module, 3.0.0) = nil, want it refused")
	}
	// A path that merely ends in the digits isn't a major version suffix.
	if err := checkServable("example.com/tlsv2", "2.0.0"); err == nil {
		t.Error("checkServable(example.com/tlsv2, 2.0.0) = nil, want it refused")
	}
	for _, version := range []string{"", "1", "1.0", "1.0.0.0", "v1.0.0", "1.0.x", "1.-1.0", "01.0.0", "1.0.0-rc.1"} {
		if err := checkServable(module, version); err == nil {
			t.Errorf("checkServable(%s, %q) = nil, want it refused as no x.y.z version", module, version)
		}
	}
}

// TestModulePathOf: the module path is read from the go.mod, wherever
// the module line sits, and a go.mod without one is an error.
func TestModulePathOf(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for contents, want := range map[string]string{
		"module go.idfoundry.dev/fapigo\n\ngo 1.27.5\n":            "go.idfoundry.dev/fapigo",
		"// a comment\n\nmodule   example.com/kit/v2  \ngo 1.27\n": "example.com/kit/v2",
		"module \"example.com/quoted\"\n":                          "example.com/quoted",
	} {
		if got, err := modulePathOf(write("go.mod", contents)); err != nil || got != want {
			t.Errorf("modulePathOf(%q) = %q, %v, want %q", contents, got, err, want)
		}
	}
	if got, err := modulePathOf(write("go.mod", "go 1.27.5\n")); err == nil {
		t.Errorf("modulePathOf(no module line) = %q, want an error", got)
	}
	if _, err := modulePathOf(filepath.Join(dir, "missing")); err == nil {
		t.Error("modulePathOf(missing file) = nil error")
	}
}

// TestComponentsNameTheirModules: each component's go.mod is the one of
// the module its tags release, so the major-version check reads the
// right path.
func TestComponentsNameTheirModules(t *testing.T) {
	for _, c := range components {
		path, err := modulePathOf(filepath.Join("..", "..", c.goMod))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if want := map[string]string{"fapigo": "go.idfoundry.dev/fapigo", "sqlstore": "go.idfoundry.dev/fapigo/sqlstore"}[c.name]; path != want {
			t.Errorf("%s releases module %q, want %q", c.name, path, want)
		}
	}
}
