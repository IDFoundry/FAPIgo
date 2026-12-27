package depcheck

import (
	"io"
	"reflect"
	"testing"
	"time"
)

type reader interface{ Read([]byte) (int, error) }

type ptrReader struct{}

func (*ptrReader) Read([]byte) (int, error) { return 0, io.EOF }

type mapReader map[string]int

func (mapReader) Read([]byte) (int, error) { return 0, io.EOF }

type sliceReader []byte

func (sliceReader) Read([]byte) (int, error) { return 0, io.EOF }

type funcReader func([]byte) (int, error)

func (f funcReader) Read(p []byte) (int, error) { return f(p) }

type chanReader chan byte

func (chanReader) Read([]byte) (int, error) { return 0, io.EOF }

type valueReader struct{}

func (valueReader) Read([]byte) (int, error) { return 0, io.EOF }

type deps struct {
	First          reader
	ClientKeyStore reader
	HTTP           reader
	CIBARARPolicy  reader
	unexported     reader
	Concrete       *ptrReader
}

func TestFindTypedNil(t *testing.T) {
	for name, tc := range map[string]struct {
		deps     deps
		found    bool
		wantName string
		wantType string
	}{
		"all nil":                {deps{}, false, "", ""},
		"values set":             {deps{First: valueReader{}, HTTP: &ptrReader{}, CIBARARPolicy: mapReader{}}, false, "", ""},
		"nil pointer":            {deps{ClientKeyStore: (*ptrReader)(nil)}, true, "deps.ClientKeyStore", "*ptrReader"},
		"nil map":                {deps{HTTP: mapReader(nil)}, true, "deps.HTTP", "mapReader"},
		"nil slice":              {deps{First: sliceReader(nil)}, true, "deps.First", "sliceReader"},
		"nil func":               {deps{First: funcReader(nil)}, true, "deps.First", "funcReader"},
		"nil chan":               {deps{First: chanReader(nil)}, true, "deps.First", "chanReader"},
		"acronyms":               {deps{CIBARARPolicy: (*ptrReader)(nil)}, true, "deps.CIBARARPolicy", "*ptrReader"},
		"first in order":         {deps{First: (*ptrReader)(nil), HTTP: mapReader(nil)}, true, "deps.First", "*ptrReader"},
		"unexported is skipped":  {deps{unexported: (*ptrReader)(nil)}, false, "", ""},
		"concrete nil is absent": {deps{Concrete: nil}, false, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, found := FindTypedNil(tc.deps)
			if found != tc.found || got.Name != tc.wantName || got.Type != tc.wantType {
				t.Fatalf("FindTypedNil = %+v, %v; want {%s %s}, %v", got, found, tc.wantName, tc.wantType, tc.found)
			}
		})
	}
}

func TestFindTypedNilQualifiesForeignTypes(t *testing.T) {
	type foreign struct{ Reader io.Reader }
	var nilPipe *io.PipeReader
	got, found := FindTypedNil(foreign{Reader: nilPipe})
	if !found || got.Name != "foreign.Reader" || got.Type != "*io.PipeReader" {
		t.Fatalf("FindTypedNil = %+v, %v; want foreign.Reader, *io.PipeReader", got, found)
	}
}

type systemClock struct{ declares bool }

func (c systemClock) ReadsSystemTime() bool { return c.declares }

func TestReadsSystemTime(t *testing.T) {
	if !ReadsSystemTime(systemClock{declares: true}) {
		t.Error("a clock declaring true doesn't read system time")
	}
	if ReadsSystemTime(systemClock{declares: false}) {
		t.Error("a clock declaring false reads system time")
	}
	if ReadsSystemTime(struct{}{}) {
		t.Error("an undeclared clock reads system time")
	}
}

func TestClockOffset(t *testing.T) {
	for name, tc := range map[string]struct {
		offset   time.Duration
		min, max time.Duration
	}{
		"behind": {-time.Hour, time.Hour, time.Hour + time.Minute},
		"ahead":  {time.Hour, time.Hour - time.Minute, time.Hour},
		"now":    {0, 0, time.Minute},
	} {
		got := ClockOffset(time.Now().Add(tc.offset))
		if got < tc.min || got > tc.max {
			t.Errorf("%s: ClockOffset = %v, want between %v and %v", name, got, tc.min, tc.max)
		}
	}
}

type renamedResult struct{}

type hasOldMethod struct{}

func (hasOldMethod) Capabilities() renamedResult { return renamedResult{} }

type hasOtherResult struct{}

func (hasOtherResult) Capabilities() string { return "" }

type hasArgument struct{}

func (hasArgument) Capabilities(bool) renamedResult { return renamedResult{} }

type onPointer struct{}

func (*onPointer) Capabilities() renamedResult { return renamedResult{} }

// TestRenamedMethod: only a method of the earlier name, taking nothing
// and returning the declaration's own type, is taken for a declaration
// made under the earlier name.
func TestRenamedMethod(t *testing.T) {
	result := reflect.TypeFor[renamedResult]()
	for name, tc := range map[string]struct {
		value any
		want  bool
	}{
		"the earlier method":         {hasOldMethod{}, true},
		"on a pointer":               {&onPointer{}, true},
		"a value without the method": {onPointer{}, false},
		"another result":             {hasOtherResult{}, false},
		"an argument":                {hasArgument{}, false},
		"no method":                  {struct{}{}, false},
		"nil":                        {nil, false},
	} {
		if got := RenamedMethod(tc.value, "Capabilities", result); got != tc.want {
			t.Errorf("%s: RenamedMethod = %v, want %v", name, got, tc.want)
		}
	}
	if RenamedMethod(hasOldMethod{}, "KeySourceCapabilities", result) {
		t.Error("RenamedMethod found a method under another name")
	}
}
