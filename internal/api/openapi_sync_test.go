package api

import (
	"bytes"
	"os"
	"testing"
)

// The specification is duplicated on purpose: one copy is embedded and served at
// /openapi.yaml, the other sits at the repository root for tooling and links.
// This guard keeps the two copies from drifting apart.
func TestOpenAPISpecCopiesAreIdentical(t *testing.T) {
	served, err := openAPISpec.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatalf("read embedded OpenAPI spec: %v", err)
	}
	repository, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatalf("read repository-root OpenAPI spec: %v", err)
	}
	if !bytes.Equal(bytes.TrimSpace(served), bytes.TrimSpace(repository)) {
		t.Fatal("openapi.yaml at the repository root does not match the embedded internal/api/openapi.yaml; update both copies")
	}
}
