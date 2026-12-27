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

// TestRequiredLibraryVersion: the library version a go.mod requires is
// read from a require block or a single require line, and a replace
// directive, or a module of a longer path, isn't taken for it.
func TestRequiredLibraryVersion(t *testing.T) {
	dir := t.TempDir()
	for contents, want := range map[string]string{
		"module m\n\nrequire (\n\tgithub.com/x/y v1.2.3\n\tgo.idfoundry.dev/fapigo v0.103.0\n)\n\nreplace go.idfoundry.dev/fapigo => ../\n": "0.103.0",
		"module m\n\nrequire go.idfoundry.dev/fapigo v1.4.0 // indirect\n":                                                                  "1.4.0",
		"module m\n\nreplace go.idfoundry.dev/fapigo v0.1.0 => ../\n\nrequire go.idfoundry.dev/fapigo v0.99.0\n":                            "0.99.0",
		"module m\n\nrequire go.idfoundry.dev/fapigo/sqlstore v0.18.0\n":                                                                    "",
		"module go.idfoundry.dev/fapigo\n\ngo 1.27.5\n":                                                                                     "",
	} {
		path := filepath.Join(dir, "go.mod")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := requiredLibraryVersion(path); err != nil || got != want {
			t.Errorf("requiredLibraryVersion(%q) = %q, %v, want %q", contents, got, err, want)
		}
	}
	if _, err := requiredLibraryVersion(filepath.Join(dir, "missing")); err == nil {
		t.Error("requiredLibraryVersion(missing file) = nil error")
	}
}

// TestCheckRequiredLibrary: a component is released when the library
// version it requires is the released one or an earlier one, and
// refused when it is later, which nobody could build.
func TestCheckRequiredLibrary(t *testing.T) {
	dir := t.TempDir()
	goMod := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(goMod, []byte("module m\n\nrequire go.idfoundry.dev/fapigo v0.103.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, library := range []string{"0.103.0", "0.103.1", "0.104.0", "1.0.0"} {
		if err := checkRequiredLibrary(goMod, library); err != nil {
			t.Errorf("checkRequiredLibrary(requires 0.103.0, library %s) = %v, want it released", library, err)
		}
	}
	for _, library := range []string{"0.102.0", "0.102.9", "0.99.0"} {
		err := checkRequiredLibrary(goMod, library)
		if err == nil || !strings.Contains(err.Error(), "nobody could build this release") {
			t.Errorf("checkRequiredLibrary(requires 0.103.0, library %s) = %v, want it refused", library, err)
		}
	}
	if err := checkRequiredLibrary(goMod, "next"); err == nil {
		t.Error("checkRequiredLibrary(library \"next\") = nil, want a version that isn't x.y.z refused")
	}
	// The library's own go.mod requires no library: nothing to check.
	if err := os.WriteFile(goMod, []byte("module go.idfoundry.dev/fapigo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRequiredLibrary(goMod, "0.1.0"); err != nil {
		t.Errorf("checkRequiredLibrary(the library's go.mod) = %v, want nil", err)
	}
}

// TestLibraryIsReleasedFirst: the library is the first component and
// sqlstore's go.mod requires a version of it, so a sqlstore released in
// the same run as the library version it requires finds that tag made.
func TestLibraryIsReleasedFirst(t *testing.T) {
	if components[0].name != libraryComponent {
		t.Fatalf("the first component is %s, want the library", components[0].name)
	}
	for _, c := range components[1:] {
		required, err := requiredLibraryVersion(filepath.Join("..", "..", c.goMod))
		if err != nil || required == "" {
			t.Errorf("%s's go.mod requires library version %q, %v: want one", c.name, required, err)
		}
	}
}
