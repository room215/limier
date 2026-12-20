package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTreeWithOptionsCopiesRootEvenWhenRootNameWouldNormallyBeSkipped(t *testing.T) {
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
	if err := CopyTreeWithOptions(src, dst, CopyOptions{}); err != nil {
		t.Fatalf("CopyTreeWithOptions() error = %v", err)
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
	if err := os.MkdirAll(filepath.Join(src, "src", "target"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "src", "target", "keep.txt"), []byte("keep"), 0o644); err != nil {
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
	if err := CopyTreeWithOptions(src, dst, CopyOptions{SkipTopLevelDirs: []string{"target"}}); err != nil {
		t.Fatalf("CopyTreeWithOptions() error = %v", err)
	}

	if _, err := os.Stat(filepath.Join(dst, "target")); !os.IsNotExist(err) {
		t.Fatalf("top-level target directory was copied into workspace, want skipped (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "src", "target", "keep.txt")); err != nil {
		t.Fatalf("nested src/target/keep.txt should be preserved: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "readonly", "file.txt"))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("copied file = %q, want %q", string(data), "hello")
	}

	// Default CopyOptions preserves top-level target for non-cargo ecosystems.
	nonCargoDst := filepath.Join(t.TempDir(), "non-cargo")
	if err := CopyTreeWithOptions(src, nonCargoDst, CopyOptions{}); err != nil {
		t.Fatalf("CopyTreeWithOptions() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(nonCargoDst, "target", "debug", "big.bin")); err != nil {
		t.Fatalf("default CopyTreeWithOptions should preserve target directory for non-cargo ecosystems: %v", err)
	}
}

func TestCopyTreeWithOptionsRejectsRootAndNestedSymlinks(t *testing.T) {
	t.Parallel()

	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, "file.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	rootLink := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(realDir, rootLink); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	if err := CopyTreeWithOptions(rootLink, filepath.Join(t.TempDir(), "dst"), CopyOptions{}); !errors.Is(err, ErrSymlinkUnsupported) {
		t.Fatalf("CopyTreeWithOptions(root symlink) error = %v, want ErrSymlinkUnsupported", err)
	}

	nestedSrc := t.TempDir()
	if err := os.Symlink(filepath.Join(realDir, "file.txt"), filepath.Join(nestedSrc, "link.txt")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	if err := CopyTreeWithOptions(nestedSrc, filepath.Join(t.TempDir(), "dst2"), CopyOptions{}); !errors.Is(err, ErrSymlinkUnsupported) {
		t.Fatalf("CopyTreeWithOptions(nested symlink) error = %v, want ErrSymlinkUnsupported", err)
	}
}
