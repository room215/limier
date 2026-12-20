package collector

import (
	"path"
	"strings"
	"testing"
)

func TestClassifyNetworkConnect(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		proto     string
		addr      string
		port      int
		wantProto string
		wantAddr  string
		wantScope string
		wantKeep  bool
	}{
		{
			name:      "external ipv4 tcp",
			proto:     "tcp4",
			addr:      "198.51.100.1",
			port:      443,
			wantProto: "tcp",
			wantAddr:  "198.51.100.1",
			wantScope: NetworkScopeExternal,
			wantKeep:  true,
		},
		{
			name:      "ipv4-mapped ipv6 unmaps to ipv4",
			proto:     "tcp6",
			addr:      "::ffff:198.51.100.1",
			port:      443,
			wantProto: "tcp",
			wantAddr:  "198.51.100.1",
			wantScope: NetworkScopeExternal,
			wantKeep:  true,
		},
		{
			name:      "external ipv6 tcp",
			proto:     "tcp",
			addr:      "2606:4700::1111",
			port:      443,
			wantProto: "tcp",
			wantAddr:  "2606:4700::1111",
			wantScope: NetworkScopeExternal,
			wantKeep:  true,
		},
		{
			name:      "aws imds ipv4",
			proto:     "tcp",
			addr:      "169.254.169.254",
			port:      80,
			wantProto: "tcp",
			wantAddr:  "169.254.169.254",
			wantScope: NetworkScopeMetadata,
			wantKeep:  true,
		},
		{
			name:      "aws imds ipv6",
			proto:     "tcp6",
			addr:      "fd00:ec2::254",
			port:      80,
			wantProto: "tcp",
			wantAddr:  "fd00:ec2::254",
			wantScope: NetworkScopeMetadata,
			wantKeep:  true,
		},
		{
			name:      "azure wireserver dns stays dns",
			proto:     "udp4",
			addr:      "168.63.129.16",
			port:      53,
			wantProto: "udp",
			wantAddr:  "168.63.129.16",
			wantScope: NetworkScopeDNS,
			wantKeep:  true,
		},
		{
			name:      "azure wireserver non-dns is metadata",
			proto:     "tcp",
			addr:      "168.63.129.16",
			port:      80,
			wantProto: "tcp",
			wantAddr:  "168.63.129.16",
			wantScope: NetworkScopeMetadata,
			wantKeep:  true,
		},
		{
			name:      "docker embedded dns is dns",
			proto:     "udp",
			addr:      "127.0.0.11",
			port:      53,
			wantProto: "udp",
			wantAddr:  "127.0.0.11",
			wantScope: NetworkScopeDNS,
			wantKeep:  true,
		},
		{
			name:      "loopback service",
			proto:     "tcp",
			addr:      "127.0.0.1",
			port:      2375,
			wantProto: "tcp",
			wantAddr:  "127.0.0.1",
			wantScope: NetworkScopeLoopback,
			wantKeep:  true,
		},
		{
			name:      "private network target",
			proto:     "tcp",
			addr:      "172.17.0.1",
			port:      8080,
			wantProto: "tcp",
			wantAddr:  "172.17.0.1",
			wantScope: NetworkScopePrivate,
			wantKeep:  true,
		},
		{
			name:     "zero port ignored",
			proto:    "tcp",
			addr:     "198.51.100.1",
			port:     0,
			wantKeep: false,
		},
		{
			name:     "invalid address ignored",
			proto:    "tcp",
			addr:     "not-an-ip",
			port:     443,
			wantKeep: false,
		},
		{
			name:     "unknown protocol ignored",
			proto:    "unix",
			addr:     "127.0.0.1",
			port:     80,
			wantKeep: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			proto, addr, scope, keep := ClassifyNetworkConnect(tc.proto, tc.addr, tc.port)
			if keep != tc.wantKeep {
				t.Fatalf("keep = %t, want %t (proto=%q addr=%q scope=%q)", keep, tc.wantKeep, proto, addr, scope)
			}
			if !tc.wantKeep {
				return
			}
			if proto != tc.wantProto || addr != tc.wantAddr || scope != tc.wantScope {
				t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)", proto, addr, scope, tc.wantProto, tc.wantAddr, tc.wantScope)
			}
		})
	}
}

func TestClassifyFileAccess(t *testing.T) {
	t.Parallel()

	const (
		readFlags  uint64 = 0
		writeFlags uint64 = 0x1 | 0x40 // O_WRONLY | O_CREAT
	)

	cases := []struct {
		name       string
		path       string
		flags      uint64
		workdir    string
		wantPath   string
		wantAccess string
		wantScope  string
		wantKeep   bool
	}{
		{
			name:       "ssh key read",
			path:       "/root/.ssh/id_rsa",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.ssh/id_rsa",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "ssh authorized_keys write",
			path:       "/home/node/.ssh/authorized_keys",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/home/node/.ssh/authorized_keys",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "aws credentials read",
			path:       "/root/.aws/credentials",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.aws/credentials",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "root npmrc read",
			path:       "/root/.npmrc",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.npmrc",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:     "workspace npmrc read ignored",
			path:     "/workspace/.npmrc",
			flags:    readFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:       "relative npmrc read caught fail-closed when cwd unknown",
			path:       ".npmrc",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   ".npmrc",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "dot-slash npmrc read caught fail-closed when cwd unknown",
			path:       "./.npmrc",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   ".npmrc",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "parent traversal npmrc read caught",
			path:       "../.npmrc",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/.npmrc",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "dot-slash ssh key read caught",
			path:       "./.ssh/id_rsa",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   ".ssh/id_rsa",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "dot-slash traversal into passwd caught",
			path:       "./../etc/passwd",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/passwd",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveSystem,
			wantKeep:   true,
		},
		{
			name:       "root workdir relative traversal into passwd caught",
			path:       "../etc/passwd",
			flags:      readFlags,
			workdir:    "/",
			wantPath:   "/etc/passwd",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveSystem,
			wantKeep:   true,
		},
		{
			name:       "proc self environ read",
			path:       "/proc/self/environ",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/proc/self/environ",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "kubernetes mounted secret read",
			path:       "/var/run/secrets/kubernetes.io/serviceaccount/token",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/var/run/secrets/kubernetes.io/serviceaccount/token",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "traversal into shadow",
			path:       "/workspace/../etc/shadow",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/shadow",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "relative traversal into passwd",
			path:       "../etc/passwd",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/passwd",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveSystem,
			wantKeep:   true,
		},
		{
			name:       "etc passwd read is sensitive system",
			path:       "/etc/passwd",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/passwd",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveSystem,
			wantKeep:   true,
		},
		{
			name:       "etc passwd write is system persistence",
			path:       "/etc/passwd",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/passwd",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "cron write is system persistence",
			path:       "/etc/cron.d/backdoor",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/cron.d/backdoor",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "bashrc write is system persistence",
			path:       "/root/.bashrc",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.bashrc",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "opt write outside workspace",
			path:       "/opt/dropper.sh",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/opt/dropper.sh",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeOutsideWorkspaceWrite,
			wantKeep:   true,
		},
		{
			name:       "custom workdir treats /workspace write as outside",
			path:       "/workspace/dropper.sh",
			flags:      writeFlags,
			workdir:    "/app",
			wantPath:   "/workspace/dropper.sh",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeOutsideWorkspaceWrite,
			wantKeep:   true,
		},
		{
			name:     "workspace write ignored",
			path:     "/workspace/node_modules/left-pad/index.js",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "npm cache write ignored",
			path:     "/root/.npm/_cacache/index-v5/abc",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "pip cache write ignored",
			path:     "/root/.cache/pip/http-v2/abc",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "home user cache write ignored",
			path:     "/home/node/.npm/_cacache/abc",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "cargo registry cache write ignored",
			path:     "/usr/local/cargo/registry/cache/crate",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:       "cargo credentials read caught",
			path:       "/usr/local/cargo/credentials.toml",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/usr/local/cargo/credentials.toml",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:     "cargo global cache wal write ignored",
			path:     "/usr/local/cargo/.global-cache-wal",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:       "cargo global cache subdir write is outside workspace write",
			path:       "/usr/local/cargo/.global-cache-tools/tool",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/usr/local/cargo/.global-cache-tools/tool",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeOutsideWorkspaceWrite,
			wantKeep:   true,
		},
		{
			name:       "usr local cargo bin write is system persistence",
			path:       "/usr/local/cargo/bin/rustc",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/usr/local/cargo/bin/rustc",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "root cargo bin write is system persistence",
			path:       "/root/.cargo/bin/cargo",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.cargo/bin/cargo",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "home local bin write is system persistence",
			path:       "/home/node/.local/bin/helper",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/home/node/.local/bin/helper",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "root gitconfig write is system persistence",
			path:       "/root/.gitconfig",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.gitconfig",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "home systemd user unit write is system persistence",
			path:       "/home/node/.config/systemd/user/backdoor.service",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/home/node/.config/systemd/user/backdoor.service",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:       "gh hosts credential read caught",
			path:       "/root/.config/gh/hosts.yml",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.config/gh/hosts.yml",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "bash history read is sensitive credential",
			path:       "/root/.bash_history",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/root/.bash_history",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "etc ssh host private key read is sensitive credential",
			path:       "/etc/ssh/ssh_host_ed25519_key",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/ssh/ssh_host_ed25519_key",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "etc ssh host public key read stays sensitive system",
			path:       "/etc/ssh/ssh_host_ed25519_key.pub",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/etc/ssh/ssh_host_ed25519_key.pub",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveSystem,
			wantKeep:   true,
		},
		{
			name:       "proc pid environ read caught",
			path:       "/proc/42/environ",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/proc/42/environ",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:       "proc thread-self environ read caught",
			path:       "/proc/thread-self/environ",
			flags:      readFlags,
			workdir:    "/workspace",
			wantPath:   "/proc/thread-self/environ",
			wantAccess: FileAccessRead,
			wantScope:  FileScopeSensitiveCredential,
			wantKeep:   true,
		},
		{
			name:     "tmp write ignored",
			path:     "/tmp/pip-build-env-123/file",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "dev null write ignored",
			path:     "/dev/null",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "runc oom_score_adj write ignored",
			path:     "/proc/self/oom_score_adj",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:     "python stdlib pycache bytecode write ignored",
			path:     "/usr/local/lib/python3.12/encodings/__pycache__/utf_8.cpython-312.pyc.139680148213968",
			flags:    writeFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
		{
			name:       "python sitecustomize persistence write caught",
			path:       "/usr/local/lib/python3.12/site-packages/sitecustomize.py",
			flags:      writeFlags,
			workdir:    "/workspace",
			wantPath:   "/usr/local/lib/python3.12/site-packages/sitecustomize.py",
			wantAccess: FileAccessWrite,
			wantScope:  FileScopeSystemPersistence,
			wantKeep:   true,
		},
		{
			name:     "shared library read ignored",
			path:     "/usr/lib/x86_64-linux-gnu/libc.so.6",
			flags:    readFlags,
			workdir:  "/workspace",
			wantKeep: false,
		},
	}

	spec := defaultBPFFileFilterSpec()
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotPath, gotAccess, gotScope, keep := ClassifyFileAccess(tc.path, tc.flags, tc.workdir)
			if keep != tc.wantKeep {
				t.Fatalf("keep = %t, want %t (path=%q access=%q scope=%q)", keep, tc.wantKeep, gotPath, gotAccess, gotScope)
			}
			if !tc.wantKeep {
				return
			}
			if gotPath != tc.wantPath || gotAccess != tc.wantAccess || gotScope != tc.wantScope {
				t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)", gotPath, gotAccess, gotScope, tc.wantPath, tc.wantAccess, tc.wantScope)
			}

			// Single-source-of-truth invariant: every path accepted by ClassifyFileAccess
			// must be emitted by both the raw do_filp_open BPF filter and the resolved
			// security_file_open BPF filter.
			if !simulateRawBPFFilter(spec, tc.path, tc.flags, tc.workdir) {
				t.Fatalf("raw BPF filter spec dropped classified path %q (flags=0x%x)", tc.path, tc.flags)
			}
			if strings.HasPrefix(gotPath, "/") && !simulateResolvedBPFFilter(spec, gotPath, tc.flags) {
				t.Fatalf("resolved BPF filter spec dropped classified path %q (flags=0x%x)", gotPath, tc.flags)
			}
		})
	}
}

func TestResolveFileDirHint(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		hint FileDirHint
		want string
	}{
		{raw: "id_rsa", hint: FileDirHintSSH, want: ".ssh/id_rsa"},
		{raw: "etc/cron.d/backdoor", hint: FileDirHintRoot, want: "/etc/cron.d/backdoor"},
		{raw: "passwd", hint: FileDirHintEtc, want: "/etc/passwd"},
		{raw: "hosts.yml", hint: FileDirHintGH, want: ".config/gh/hosts.yml"},
		{raw: "/etc/passwd", hint: FileDirHintSSH, want: "/etc/passwd"},
		{raw: "id_rsa", hint: FileDirHintNone, want: "id_rsa"},
	}

	for _, tc := range cases {
		if got := ResolveFileDirHint(tc.raw, tc.hint); got != tc.want {
			t.Fatalf("ResolveFileDirHint(%q, %d) = %q, want %q", tc.raw, tc.hint, got, tc.want)
		}
	}
}

func TestNormalizeWorkdir(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{in: "", want: "/workspace"},
		{in: "  /app/sub/ ", want: "/app/sub"},
		{in: "../app", want: "/app"},
		{in: ".", want: "/"},
		{in: "/", want: "/"},
	}
	for _, tc := range cases {
		if got := NormalizeWorkdir(tc.in); got != tc.want {
			t.Fatalf("NormalizeWorkdir(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func simulateRawBPFFilter(spec bpfFileFilterSpec, rawPath string, flags uint64, workdir string) bool {
	if rawPath == "" {
		return false
	}
	normWorkdir := NormalizeWorkdir(workdir)
	if strings.HasPrefix(rawPath, "/") {
		if (flags & LinuxOpenWriteFlags) != 0 {
			skip := false
			if normWorkdir != "/" && strings.HasPrefix(rawPath, normWorkdir+"/") && !strings.HasPrefix(rawPath, normWorkdir+"/..") {
				skip = true
			}
			if !skip {
				for _, prefix := range spec.WriteSkipPrefixes {
					if strings.HasPrefix(rawPath, prefix) {
						skip = true
						break
					}
				}
			}
			if !skip {
				return true
			}
		}
		if strings.HasPrefix(rawPath, "/root/") {
			skipped := false
			for _, skipPrefix := range spec.RootReadSkipPrefixes {
				if strings.HasPrefix(rawPath, skipPrefix) {
					skipped = true
					break
				}
			}
			if !skipped {
				return true
			}
		}
		if spec.ProcPIDReadEnabled && strings.HasPrefix(rawPath, "/proc/") && len(rawPath) > len("/proc/") {
			b := rawPath[len("/proc/")]
			if b >= '0' && b <= '9' {
				return true
			}
		}
		for _, prefix := range spec.AbsoluteReadPrefixes {
			if prefix == "/root/" {
				continue
			}
			if strings.HasPrefix(rawPath, prefix) {
				return true
			}
		}
		if normWorkdir != "/" && strings.HasPrefix(rawPath, normWorkdir+"/..") {
			return true
		}
		return false
	}
	if strings.HasPrefix(rawPath, ".") {
		candidate := strings.TrimPrefix(rawPath, "./")
		for _, prefix := range spec.RelativeDotPrefixes {
			if strings.HasPrefix(candidate, prefix) {
				return true
			}
		}
	}
	return false
}

func simulateResolvedBPFFilter(spec bpfFileFilterSpec, cleanPath string, flags uint64) bool {
	if (flags & LinuxOpenWriteFlags) != 0 {
		if strings.HasPrefix(cleanPath, "/tmp/") || strings.HasPrefix(cleanPath, "/var/tmp/") {
			return false
		}
		return true
	}
	base := path.Base(cleanPath)
	for _, wantBase := range spec.SecurityOpenSensitiveBasenames {
		if base == wantBase {
			return true
		}
	}
	parts := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	// Simulate checking d0..d4 (file + up to 4 ancestor directories).
	checked := parts
	if len(checked) > 5 {
		checked = checked[len(checked)-5:]
	}
	for _, seg := range checked {
		for _, wantSeg := range spec.SecurityOpenSensitiveDirSegments {
			if seg == wantSeg {
				return true
			}
		}
		for _, wantPrefix := range spec.SecurityOpenSensitiveDirPrefixes {
			if strings.HasPrefix(seg, wantPrefix) {
				return true
			}
		}
	}
	return false
}
