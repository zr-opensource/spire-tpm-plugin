package common

import (
	"strings"
	"testing"
)

func TestOpenTPMMissingPath(t *testing.T) {
	_, err := OpenTPM("/nonexistent/tpmrm9")
	if err == nil || !strings.Contains(err.Error(), "tpm_path") {
		t.Fatalf("want an error naming tpm_path, got %v", err)
	}
}
