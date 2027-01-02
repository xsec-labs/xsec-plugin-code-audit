package jsonv

import (
	"strings"
	"testing"
)

func TestParseRefusesDuplicateKeys(t *testing.T) {
	// The second spelling of "a" is the same key.
	_, err := Parse([]byte(`[{"a":1,"b":{"a":2},"\u0061":3}]`))
	if err == nil || !strings.Contains(err.Error(), `duplicate object key "a"`) {
		t.Fatalf("got %v", err)
	}
}
