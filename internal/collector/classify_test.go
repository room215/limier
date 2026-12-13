package collector

import "testing"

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
		})
	}
}
