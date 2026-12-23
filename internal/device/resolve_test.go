package device

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRegularFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "img.xfs")
	if err := os.WriteFile(p, make([]byte, 512), 0644); err != nil {
		t.Fatal(err)
	}
	res, err := Resolve(p)
	if err != nil {
		t.Fatalf("Resolve regular file: %v", err)
	}
	if res.DevicePath != p || res.MountPoint != "" {
		t.Fatalf("unexpected resolve result: %+v", res)
	}
}
