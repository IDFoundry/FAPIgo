package sealkeys

import (
	"bytes"
	"strings"
	"testing"
)

func key(seed byte) []byte {
	k := make([]byte, Size)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func TestCheck(t *testing.T) {
	almost := bytes.Repeat([]byte{7}, Size)
	almost[Size-1] = 8
	for name, tc := range map[string]struct {
		keys    [][]byte
		wantErr string
	}{
		"one key":             {[][]byte{key(1)}, ""},
		"two keys":            {[][]byte{key(1), key(2)}, ""},
		"one byte differs":    {[][]byte{almost}, ""},
		"none":                {nil, "test: keys must hold at least one key"},
		"short":               {[][]byte{key(1)[:31]}, "test: keys[0] is 31 bytes"},
		"long":                {[][]byte{append(key(1), 0)}, "test: keys[0] is 33 bytes"},
		"all zero":            {[][]byte{make([]byte, Size)}, "test: keys[0] is one byte repeated"},
		"repeated byte later": {[][]byte{key(1), bytes.Repeat([]byte{0xab}, Size)}, "test: keys[1] is one byte repeated"},
		"duplicate":           {[][]byte{key(1), key(2), key(1)}, "test: keys[2] repeats keys[0]"},
		"passphrase":          {[][]byte{[]byte("correct horse battery staple!!!!")}, "test: keys[0] is all printable text"},
		"undecoded hex":       {[][]byte{key(1), []byte("00112233445566778899aabbccddeeff")}, "test: keys[1] is all printable text"},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckList("test", "keys", tc.keys)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckList: %v", err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Fatalf("CheckList error = %v, want one starting %q", err, tc.wantErr)
			}
		})
	}
}

// TestCheckEachNamesEachArgument checks CheckEach names a key by the
// argument it came from, and a repeat by both.
func TestCheckEachNamesEachArgument(t *testing.T) {
	names := []string{"macKey", "encKey"}
	for name, tc := range map[string]struct {
		keys    [][]byte
		wantErr string
	}{
		"distinct":     {[][]byte{key(1), key(2)}, ""},
		"short second": {[][]byte{key(1), key(2)[:16]}, "test: encKey is 16 bytes, want 32"},
		"repeat":       {[][]byte{key(1), key(1)}, "test: encKey repeats macKey"},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckEach("test", names, tc.keys)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckEach: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("CheckEach error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
