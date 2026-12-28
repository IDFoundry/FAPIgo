package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestJSONEqual(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{`1`, `1.0`, true},
		{`0`, `-0`, true},
		{`[0]`, `[-0.0]`, true},
		{`{"a":1,"b":[1,2]}`, `{"b":[1,2],"a":1}`, true},
		{`"x"`, `"x"`, true},
		{`[1,2]`, `[2,1]`, false},
		{`1`, `"1"`, false},
		{`null`, `false`, false},
		{`{"a":{"b":1}}`, `{"a":{"b":2}}`, false},
	} {
		got, err := jsonEqual(json.RawMessage(tc.a), json.RawMessage(tc.b))
		if err != nil || got != tc.want {
			t.Errorf("jsonEqual(%s, %s) = %v, %v; want %v", tc.a, tc.b, got, err, tc.want)
		}
	}
	if _, err := jsonEqual(json.RawMessage(`1`), json.RawMessage(`{`)); err == nil {
		t.Error("jsonEqual(malformed) = nil error, want error")
	}
}

func TestUnionAndIntersectArrays(t *testing.T) {
	union, err := unionArrays(json.RawMessage(`["a",1,"a"]`), json.RawMessage(`[1.0,"b","b",{"x":1}]`))
	if err != nil || string(union) != `["a",1,"a","b",{"x":1}]` {
		t.Errorf("unionArrays = %s, %v", union, err)
	}
	intersection, err := intersectArrays(json.RawMessage(`["a",1,"c"]`), json.RawMessage(`[1.0,"a"]`))
	if err != nil || string(intersection) != `["a",1]` {
		t.Errorf("intersectArrays = %s, %v", intersection, err)
	}
	if _, err := unionArrays(json.RawMessage(`["a"]`), json.RawMessage(`[{]`)); err == nil {
		t.Error("unionArrays(malformed) = nil error, want error")
	}
}

// TestPolicySetOperationsAreNotQuadratic covers policies with large
// arrays. A Trust Chain's superiors choose them, and chains are resolved
// before a client authenticates, so comparing every pair of values let
// one ~300 KB policy take minutes to validate, merge or apply.
//
// Rather than time the work, which takes as long as the machine's load
// makes it, the test checks how its cost per value grows with the number
// of values. Linear work costs about the same per value at any size;
// comparing every pair of values costs per value in proportion to the
// size, so up to twelve times as much at twelve times the size once the
// pairs dominate. The test allows twice as much. Allocations are counted
// exactly, and catch a comparison that decodes the values it compares,
// as the quadratic version did. CPU time catches one that allocates
// nothing (canonical forms or decoded values compared pairwise): it
// doesn't count the time other processes have the CPU, no garbage
// collection runs while it is measured, and the lower of two runs at
// each size discounts what load still does to it (a busy sibling
// hyperthread, a lower clock speed).
func TestPolicySetOperationsAreNotQuadratic(t *testing.T) {
	// maxGrowth is how many times the cost per value may grow from the
	// smaller size to the larger. Measured with and without the race
	// detector, on an idle machine and a heavily loaded one, the linear
	// code's grows by at most about 1.2, while comparing canonical forms
	// pairwise instead grows it more than 3 times (more than 7 without
	// the race detector).
	const maxGrowth = 2

	// Allocations first, at sizes small enough for a version decoding
	// both values of every pair it compares to fail in seconds: at the
	// sizes below it would run for many minutes.
	small, large := measurePolicySetWork(t, 25), measurePolicySetWork(t, 200)
	if large.allocs > maxGrowth*small.allocs {
		t.Fatalf("merging and applying 200-value policies allocates %.0f times per value, %.1f times the %.0f per value with 25 values",
			large.allocs, large.allocs/small.allocs, small.allocs)
	}

	const smallN, largeN = 250, 3000
	small, large = measurePolicySetWork(t, smallN), measurePolicySetWork(t, largeN)
	small, large = small.lower(measurePolicySetWork(t, smallN)), large.lower(measurePolicySetWork(t, largeN))
	t.Logf("per value: %.0f allocations and %v of CPU time with %d values, %.0f and %v with %d",
		small.allocs, small.cpu, smallN, large.allocs, large.cpu, largeN)
	if large.allocs > maxGrowth*small.allocs {
		t.Errorf("merging and applying %d-value policies allocates %.0f times per value, %.1f times the %.0f per value with %d values",
			largeN, large.allocs, large.allocs/small.allocs, small.allocs, smallN)
	}
	if large.cpu > maxGrowth*small.cpu {
		t.Errorf("merging and applying %d-value policies takes %v of CPU time per value, %.1f times the %v per value with %d values",
			largeN, large.cpu, float64(large.cpu)/float64(small.cpu), small.cpu, smallN)
	}
}

// policySetWork is what merging and applying the policies of
// TestPolicySetOperationsAreNotQuadratic costs per value of their
// arrays: heap allocations, and CPU time (see cpuTime).
type policySetWork struct {
	allocs float64
	cpu    time.Duration
}

// lower is the lower of w's and other's costs, each kind on its own.
func (w policySetWork) lower(other policySetWork) policySetWork {
	return policySetWork{allocs: min(w.allocs, other.allocs), cpu: min(w.cpu, other.cpu)}
}

// measurePolicySetWork merges a policy whose redirect_uris has value,
// subset_of and superset_of arrays of n values with one whose
// redirect_uris has subset_of and superset_of arrays and whose contacts
// has a one_of array of those same n values, each with n
// metadata_policy_crit names, and applies the result to metadata whose
// redirect_uris holds them all, returning what that costs per value.
func measurePolicySetWork(t *testing.T, n int) policySetWork {
	t.Helper()
	values := make([]string, n)
	for i := range values {
		values[i] = fmt.Sprintf(`"https://rp.example/cb/%d"`, i)
	}
	arr := "[" + strings.Join(values, ",") + "]"
	policy := mustPolicy(t, fmt.Sprintf(`{"openid_relying_party":{"redirect_uris":{"value":%[1]s,"subset_of":%[1]s,"superset_of":%[1]s}}}`, arr))
	next := mustPolicy(t, fmt.Sprintf(`{"openid_relying_party":{"redirect_uris":{"subset_of":%[1]s,"superset_of":%[1]s},"contacts":{"one_of":%[1]s}}}`, arr))
	crit := make([]string, n)
	for i := range crit {
		crit[i] = fmt.Sprintf("op_%d", i)
	}
	metadata := map[string]json.RawMessage{
		"openid_relying_party": json.RawMessage(`{"redirect_uris":` + arr + `,"contacts":` + values[n-1] + `}`),
	}

	// No garbage collection runs while the work is measured: which
	// collections a run pays for depends on when they fall and on how
	// many idle CPUs help mark, not on the run's own work.
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpuBefore := cpuTime(t)
	merged, mergeErr := mergePolicy(policy, crit, next, crit)
	var applyErr error
	if mergeErr == nil {
		_, applyErr = applyPolicy(merged, crit, metadata)
	}
	cpu := cpuTime(t) - cpuBefore
	runtime.ReadMemStats(&after)
	if mergeErr != nil {
		t.Fatalf("mergePolicy: %v", mergeErr)
	}
	if applyErr != nil {
		t.Fatalf("applyPolicy: %v", applyErr)
	}
	return policySetWork{
		allocs: float64(after.Mallocs-before.Mallocs) / float64(n),
		cpu:    cpu / time.Duration(n),
	}
}

// TestPolicySetOperationsRejectUndecodableValues covers array elements
// that are valid JSON but can't be decoded for comparison (a number out
// of float64's range): each set operation reports a policy error.
func TestPolicySetOperationsRejectUndecodableValues(t *testing.T) {
	const huge = `1e400`
	for name, policy := range map[string]string{
		"subset check":      `{"x":{"y":{"add":[1],"subset_of":[` + huge + `]}}}`,
		"value in one_of":   `{"x":{"y":{"value":1,"one_of":[` + huge + `]}}}`,
		"undecodable value": `{"x":{"y":{"value":` + huge + `,"one_of":[1]}}}`,
	} {
		if err := validateMetadataPolicy(mustPolicy(t, policy), nil); !errors.Is(err, errPolicyError) {
			t.Errorf("validateMetadataPolicy(%s) = %v, want errPolicyError", name, err)
		}
	}

	for name, tc := range map[string]struct{ policy, metadata string }{
		"superset_of":         {`{"x":{"y":{"superset_of":[1]}}}`, `{"x":{"y":[` + huge + `]}}`},
		"subset_of intersect": {`{"x":{"y":{"subset_of":[` + huge + `]}}}`, `{"x":{"y":[1]}}`},
		"add union":           {`{"x":{"y":{"add":[1]}}}`, `{"x":{"y":[` + huge + `]}}`},
		"one_of":              {`{"x":{"y":{"one_of":[` + huge + `]}}}`, `{"x":{"y":1}}`},
	} {
		var md map[string]json.RawMessage
		if err := json.Unmarshal([]byte(tc.metadata), &md); err != nil {
			t.Fatal(err)
		}
		if _, err := applyPolicy(mustPolicy(t, tc.policy), nil, md); !errors.Is(err, errPolicyError) {
			t.Errorf("applyPolicy(%s) = %v, want errPolicyError", name, err)
		}
	}

	if _, err := unionArrays(json.RawMessage(`[1]`), json.RawMessage(`[`+huge+`]`)); !errors.Is(err, errPolicyError) {
		t.Errorf("unionArrays(undecodable) = %v, want errPolicyError", err)
	}
	if _, err := jsonEqual(json.RawMessage(huge), json.RawMessage(`1`)); !errors.Is(err, errPolicyError) {
		t.Errorf("jsonEqual(undecodable) = %v, want errPolicyError", err)
	}
}
