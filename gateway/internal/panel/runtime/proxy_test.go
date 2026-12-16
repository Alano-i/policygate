package runtime

import (
	"bytes"
	"testing"
)

func TestFrameRedaction(t *testing.T) {
	clean := []byte("{ \"stream\": 42, \"download\": 100 }\n")
	if !bytes.Equal(clean, sanitize(clean, "unit-password")) {
		t.Fatal("changed a clean frame")
	}
	for _, data := range []string{`{"error":"invalid unit-\u0070assword"}`, `{"password":"unit-password"}`, "Bearer unit-password"} {
		if bytes.Contains(sanitize([]byte(data), "unit-password"), []byte("unit-password")) {
			t.Fatal("leak")
		}
	}
	if bytes.Contains(sanitize([]byte(`{"payload":"invalid pw"}`), "pw"), []byte("pw")) {
		t.Fatal("short credential disclosed")
	}
}
