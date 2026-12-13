package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTreeCopiesRootEvenWhenRootNameWouldNormallyBeSkipped(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	src := filepath.Join(parent, "node_modules")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	fixtureFile := filepath.Join(src, "package.json")
	if err := os.WriteFile(fixtureFile, []byte("{\"name\":\"fixture\"}\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	dst := filepath.Join(t.TempDir(), "workspace")
	if err := CopyTree(src, dst); err != nil {
		t.Fatalf("CopyTree() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(dst, "package.json"))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != "{\"name\":\"fixture\"}\n" {
		t.Fatalf("copied file = %q, want fixture contents", string(data))
	}
}

func TestCopyTreeSkipsCargoTargetAndCopiesReadOnlyFixtureDirs(t *testing.T) {
	t.Parallel()

	src := filepath.Join(t.TempDir(), "fixture")
	if err := os.MkdirAll(filepath.Join(src, "target", "debug"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "target", "debug", "big.bin"), []byte("skip-me"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	readonlyDir := filepath.Join(src, "readonly")
	if err := os.MkdirAll(readonlyDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(readonlyDir, "file.txt"), []byte("hello"), 0o444); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.Chmod(readonlyDir, 0o555); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonlyDir, 0o755) })

	dst := filepath.Join(t.TempDir(), "workspace")
	if err := CopyTree(src, dst); err != nil {
		t.Fatalf("CopyTree() error = %v", err)
	}

	if _, err := os.Stat(filepath.Join(dst, "target")); !os.IsNotExist(err) {
		t.Fatalf("target directory was copied into workspace, want skipped (err=%v)", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "readonly", "file.txt"))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("copied file = %q, want %q", string(data), "hello")
	}
}
