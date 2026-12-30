package limier

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

type localNPMPackage struct {
	Name         string
	Version      string
	Scripts      map[string]string
	Dependencies map[string]string
	Files        map[string]string
}

type localNPMRegistry struct {
	LocalURL     string
	ContainerURL string
	Close        func()
}

func startLocalNPMRegistry(t *testing.T, packages []localNPMPackage, containerAccessible bool) localNPMRegistry {
	t.Helper()

	type builtVersion struct {
		pkg       localNPMPackage
		tarball   []byte
		integrity string
	}

	byName := map[string]map[string]builtVersion{}
	tarballs := map[string][]byte{}
	for _, pkg := range packages {
		tgz := buildNPMTarball(t, pkg)
		sum := sha512.Sum512(tgz)
		integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])

		if byName[pkg.Name] == nil {
			byName[pkg.Name] = map[string]builtVersion{}
		}
		byName[pkg.Name][pkg.Version] = builtVersion{
			pkg:       pkg,
			tarball:   tgz,
			integrity: integrity,
		}
		tarballs[fmt.Sprintf("/-/%s-%s.tgz", pkg.Name, pkg.Version)] = tgz
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if tgz, ok := tarballs[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(tgz)))
			if r.Method == http.MethodHead {
				return
			}
			_, _ = w.Write(tgz)
			return
		}

		name := strings.TrimPrefix(r.URL.Path, "/")
		versions, ok := byName[name]
		if !ok {
			http.NotFound(w, r)
			return
		}

		host := r.Host
		if strings.TrimSpace(host) == "" {
			host = "127.0.0.1"
		}

		versionNames := make([]string, 0, len(versions))
		for v := range versions {
			versionNames = append(versionNames, v)
		}
		sort.Strings(versionNames)

		manifestVersions := make(map[string]any, len(versions))
		for _, v := range versionNames {
			built := versions[v]
			entry := map[string]any{
				"name":    built.pkg.Name,
				"version": built.pkg.Version,
				"dist": map[string]any{
					"tarball":   fmt.Sprintf("http://%s/-/%s-%s.tgz", host, built.pkg.Name, built.pkg.Version),
					"integrity": built.integrity,
				},
			}
			if len(built.pkg.Scripts) > 0 {
				entry["scripts"] = built.pkg.Scripts
			}
			if len(built.pkg.Dependencies) > 0 {
				entry["dependencies"] = built.pkg.Dependencies
			}
			manifestVersions[v] = entry
		}

		packument := map[string]any{
			"name":     name,
			"versions": manifestVersions,
			"dist-tags": map[string]string{
				"latest": versionNames[len(versionNames)-1],
			},
		}

		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(packument)
	})

	bindHost := "127.0.0.1"
	containerHost := "127.0.0.1"
	if containerAccessible {
		if runtime.GOOS == "linux" {
			bindHost = resolveDockerHostForRegistry(t)
			containerHost = bindHost
		} else {
			containerHost = "host.docker.internal"
		}
	}
	bindAddr := net.JoinHostPort(bindHost, "0")
	ln, err := net.Listen("tcp4", bindAddr)
	if err != nil {
		t.Fatalf("listen local npm registry (%s): %v", bindAddr, err)
	}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = server.Serve(ln)
	}()

	closeFn := func() {
		_ = server.Close()
		_ = ln.Close()
	}
	t.Cleanup(closeFn)

	port := ln.Addr().(*net.TCPAddr).Port
	localURL := fmt.Sprintf("http://%s:%d", bindHost, port)
	containerURL := fmt.Sprintf("http://%s:%d", containerHost, port)

	return localNPMRegistry{
		LocalURL:     localURL,
		ContainerURL: containerURL,
		Close:        closeFn,
	}
}

func resolveDockerHostForRegistry(t *testing.T) string {
	t.Helper()

	if runtime.GOOS != "linux" {
		return "host.docker.internal"
	}

	if out, err := exec.Command("docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}").Output(); err == nil {
		if gw := strings.TrimSpace(string(out)); net.ParseIP(gw) != nil {
			return gw
		}
	}

	if iface, err := net.InterfaceByName("docker0"); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				if ipNet, ok := addr.(*net.IPNet); ok {
					if v4 := ipNet.IP.To4(); v4 != nil {
						return v4.String()
					}
				}
			}
		}
	}

	t.Fatal("unable to determine Linux Docker bridge gateway IP for local npm registry")
	return ""
}

func buildNPMTarball(t *testing.T, pkg localNPMPackage) []byte {
	t.Helper()

	files := map[string]string{}
	for name, content := range pkg.Files {
		files[path.Clean(strings.TrimPrefix(name, "/"))] = content
	}

	if _, hasManifest := files["package.json"]; !hasManifest {
		manifest := map[string]any{
			"name":    pkg.Name,
			"version": pkg.Version,
			"main":    "index.js",
		}
		if len(pkg.Scripts) > 0 {
			manifest["scripts"] = pkg.Scripts
		}
		if len(pkg.Dependencies) > 0 {
			manifest["dependencies"] = pkg.Dependencies
		}
		encoded, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatalf("marshal package.json for %s@%s: %v", pkg.Name, pkg.Version, err)
		}
		files["package.json"] = string(encoded) + "\n"
	}

	if _, hasIndex := files["index.js"]; !hasIndex {
		files["index.js"] = "module.exports = { ready: true };\n"
	}

	prefixed := make(map[string]string, len(files))
	for name, content := range files {
		prefixed[path.Join("package", name)] = content
	}

	return buildTarGz(t, prefixed)
}

type localPIPPackage struct {
	Name            string
	Module          string
	Version         string
	InitPython      string
	BuildHookPython string // When non-empty, emits a PEP 517 .tar.gz sdist instead of a .whl.
}

func writeLocalPIPFindLinks(t *testing.T, packages []localPIPPackage) string {
	t.Helper()

	dir := t.TempDir()
	for _, pkg := range packages {
		moduleName := pkg.Module
		if strings.TrimSpace(moduleName) == "" {
			moduleName = strings.ReplaceAll(pkg.Name, "-", "_")
		}
		initPy := pkg.InitPython
		if strings.TrimSpace(initPy) == "" {
			initPy = fmt.Sprintf("VERSION = %q\n", pkg.Version)
		}

		distName := strings.ReplaceAll(pkg.Name, "-", "_")
		if strings.TrimSpace(pkg.BuildHookPython) == "" {
			whlPath := filepath.Join(dir, fmt.Sprintf("%s-%s-py3-none-any.whl", distName, pkg.Version))
			writeLocalPIPWheel(t, whlPath, pkg.Name, distName, moduleName, pkg.Version, initPy)
		} else {
			sdistPath := filepath.Join(dir, fmt.Sprintf("%s-%s.tar.gz", distName, pkg.Version))
			writeLocalPIPSdist(t, sdistPath, pkg.Name, distName, moduleName, pkg.Version, initPy, pkg.BuildHookPython)
		}
	}

	return dir
}

func writeLocalPIPWheel(t *testing.T, outPath string, pkgName string, distName string, moduleName string, version string, initPy string) {
	t.Helper()

	distInfo := fmt.Sprintf("%s-%s.dist-info", distName, version)
	metadata := fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\n", pkgName, version)
	wheelMeta := "Wheel-Version: 1.0\nGenerator: limier-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"

	entries := map[string]string{
		path.Join(moduleName, "__init__.py"): initPy,
		path.Join(distInfo, "METADATA"):      metadata,
		path.Join(distInfo, "WHEEL"):         wheelMeta,
	}

	names := sortedKeys(entries)
	var record strings.Builder
	for _, name := range names {
		sum := sha256.Sum256([]byte(entries[name]))
		b64 := base64.RawURLEncoding.EncodeToString(sum[:])
		fmt.Fprintf(&record, "%s,sha256=%s,%d\n", name, b64, len(entries[name]))
	}
	recordPath := path.Join(distInfo, "RECORD")
	fmt.Fprintf(&record, "%s,,\n", recordPath)
	entries[recordPath] = record.String()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range sortedKeys(entries) {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		hdr.Modified = time.Unix(1700000000, 0).UTC()
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create wheel entry %q: %v", name, err)
		}
		if _, err := io.WriteString(w, entries[name]); err != nil {
			t.Fatalf("write wheel entry %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close wheel %q: %v", outPath, err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write wheel %q: %v", outPath, err)
	}
}

func writeLocalPIPSdist(t *testing.T, outPath string, pkgName string, distName string, moduleName string, version string, initPy string, buildHookPy string) {
	t.Helper()

	root := fmt.Sprintf("%s-%s", distName, version)
	pyproject := strings.Join([]string{
		"[build-system]",
		"requires = []",
		`build-backend = "_limier_build"`,
		`backend-path = ["."]`,
		"",
	}, "\n")

	backend := fmt.Sprintf(`import base64
import hashlib
import os
import zipfile

PKG_NAME = %q
DIST_NAME = %q
MODULE_NAME = %q
VERSION = %q

def _run_hook():
%s

def get_requires_for_build_wheel(config_settings=None):
    return []

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _run_hook()
    wheel_name = f"{DIST_NAME}-{VERSION}-py3-none-any.whl"
    wheel_path = os.path.join(wheel_directory, wheel_name)
    dist_info = f"{DIST_NAME}-{VERSION}.dist-info"
    with open(os.path.join(os.path.dirname(__file__), MODULE_NAME, "__init__.py"), "rb") as fh:
        init_bytes = fh.read()
    files = {
        f"{MODULE_NAME}/__init__.py": init_bytes,
        f"{dist_info}/METADATA": f"Metadata-Version: 2.1\nName: {PKG_NAME}\nVersion: {VERSION}\n".encode("utf-8"),
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: limier-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record_lines = []
    for name in sorted(files):
        digest = base64.urlsafe_b64encode(hashlib.sha256(files[name]).digest()).rstrip(b"=").decode("ascii")
        record_lines.append(f"{name},sha256={digest},{len(files[name])}\n")
    record_path = f"{dist_info}/RECORD"
    record_lines.append(f"{record_path},,\n")
    files[record_path] = "".join(record_lines).encode("utf-8")
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(files):
            zf.writestr(name, files[name])
    return wheel_name
`, pkgName, distName, moduleName, version, indentPythonBlock(buildHookPy, 4))

	pkgInfo := fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\n", pkgName, version)
	files := map[string]string{
		path.Join(root, "PKG-INFO"):                pkgInfo,
		path.Join(root, "pyproject.toml"):          pyproject,
		path.Join(root, "_limier_build.py"):        backend,
		path.Join(root, moduleName, "__init__.py"): initPy,
	}

	data := buildTarGz(t, files)
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		t.Fatalf("write sdist %q: %v", outPath, err)
	}
}

func indentPythonBlock(code string, spaces int) string {
	prefix := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimRight(code, "\n"), "\n")
	if len(lines) == 0 {
		return prefix + "pass"
	}
	var out []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
		} else {
			out = append(out, prefix+line)
		}
	}
	return strings.Join(out, "\n")
}

type localCargoCrate struct {
	Name    string
	Version string
	LibRS   string
	BuildRS string
}

func writeLocalCargoRegistry(t *testing.T, crates []localCargoCrate) string {
	t.Helper()

	registryDir := t.TempDir()
	indexLinesByCrate := map[string][]string{}

	for _, crate := range crates {
		root := fmt.Sprintf("%s-%s", crate.Name, crate.Version)
		libRS := crate.LibRS
		if strings.TrimSpace(libRS) == "" {
			libRS = "pub fn ready() -> bool { true }\n"
		}

		cargoToml := strings.Join([]string{
			"[package]",
			fmt.Sprintf("name = %q", crate.Name),
			fmt.Sprintf("version = %q", crate.Version),
			`edition = "2021"`,
			"",
		}, "\n")

		files := map[string]string{
			path.Join(root, "Cargo.toml"): cargoToml,
			path.Join(root, "src/lib.rs"): libRS,
		}
		if strings.TrimSpace(crate.BuildRS) != "" {
			files[path.Join(root, "build.rs")] = crate.BuildRS
		}

		crateBytes := buildTarGz(t, files)
		cratePath := filepath.Join(registryDir, fmt.Sprintf("%s-%s.crate", crate.Name, crate.Version))
		if err := os.WriteFile(cratePath, crateBytes, 0o644); err != nil {
			t.Fatalf("write crate %q: %v", cratePath, err)
		}

		sum := sha256.Sum256(crateBytes)
		indexEntry, err := json.Marshal(map[string]any{
			"name":     crate.Name,
			"vers":     crate.Version,
			"deps":     []any{},
			"cksum":    hex.EncodeToString(sum[:]),
			"features": map[string][]string{},
			"yanked":   false,
		})
		if err != nil {
			t.Fatalf("marshal Cargo index entry for %s@%s: %v", crate.Name, crate.Version, err)
		}
		indexLinesByCrate[crate.Name] = append(indexLinesByCrate[crate.Name], string(indexEntry))
	}

	for name, lines := range indexLinesByCrate {
		indexPath := filepath.Join(registryDir, "index", filepath.FromSlash(cargoIndexRelPath(name)))
		if err := os.MkdirAll(filepath.Dir(indexPath), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", filepath.Dir(indexPath), err)
		}
		content := strings.Join(lines, "\n") + "\n"
		if err := os.WriteFile(indexPath, []byte(content), 0o644); err != nil {
			t.Fatalf("write Cargo index %q: %v", indexPath, err)
		}
	}

	return registryDir
}

func cargoIndexRelPath(crateName string) string {
	lower := strings.ToLower(strings.TrimSpace(crateName))
	switch len(lower) {
	case 1:
		return "1/" + lower
	case 2:
		return "2/" + lower
	case 3:
		return "3/" + lower[:1] + "/" + lower
	default:
		return lower[:2] + "/" + lower[2:4] + "/" + lower
	}
}

func buildTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	for _, name := range sortedKeys(files) {
		body := []byte(files[name])
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("write tar body %q: %v", name, err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestLocalRegistryHelpersBuildValidArtifacts(t *testing.T) {
	t.Parallel()

	// 1. npm local HTTP registry serves packument + integrity-matched tarball.
	reg := startLocalNPMRegistry(t, []localNPMPackage{
		{Name: "limier-demo", Version: "1.0.0"},
		{
			Name:    "limier-demo",
			Version: "1.1.0",
			Scripts: map[string]string{"postinstall": "curl --version"},
		},
	}, false)

	resp, err := http.Get(reg.LocalURL + "/limier-demo")
	if err != nil {
		t.Fatalf("GET packument: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("packument status = %d, want 200", resp.StatusCode)
	}

	var doc struct {
		Name     string `json:"name"`
		Versions map[string]struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode packument: %v", err)
	}
	if doc.Name != "limier-demo" || len(doc.Versions) != 2 {
		t.Fatalf("packument = %#v, want limier-demo with 2 versions", doc)
	}

	tgzResp, err := http.Get(doc.Versions["1.1.0"].Dist.Tarball)
	if err != nil {
		t.Fatalf("GET tarball: %v", err)
	}
	defer tgzResp.Body.Close()
	tgzBytes, err := io.ReadAll(tgzResp.Body)
	if err != nil {
		t.Fatalf("read tarball: %v", err)
	}
	sum := sha512.Sum512(tgzBytes)
	wantIntegrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	if got := doc.Versions["1.1.0"].Dist.Integrity; got != wantIntegrity {
		t.Fatalf("integrity = %q, want %q", got, wantIntegrity)
	}

	// 2. pip find-links builder emits both .whl and PEP 517 .tar.gz sdist.
	pipDir := writeLocalPIPFindLinks(t, []localPIPPackage{
		{Name: "limier-pip-demo", Version: "1.0.0"},
		{Name: "limier-pip-demo", Version: "1.1.0", BuildHookPython: "pass\n"},
	})
	if _, err := os.Stat(filepath.Join(pipDir, "limier_pip_demo-1.0.0-py3-none-any.whl")); err != nil {
		t.Fatalf("missing wheel artifact: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pipDir, "limier_pip_demo-1.1.0.tar.gz")); err != nil {
		t.Fatalf("missing sdist artifact: %v", err)
	}

	// 3. cargo local-registry builder emits .crate and index JSON lines.
	cargoDir := writeLocalCargoRegistry(t, []localCargoCrate{
		{Name: "limier-crate", Version: "1.0.0"},
		{Name: "limier-crate", Version: "1.1.0", BuildRS: "fn main() {}\n"},
	})
	indexPath := filepath.Join(cargoDir, "index", "li", "mi", "limier-crate")
	indexData, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read Cargo index %q: %v", indexPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(indexData)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Cargo index lines = %d, want 2:\n%s", len(lines), string(indexData))
	}
}
