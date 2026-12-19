package collector

import (
	"net/netip"
	"path"
	"strings"
)

const (
	// Linux O_WRONLY (0x1) | O_RDWR (0x2) | O_CREAT (0x40) | O_TRUNC (0x200).
	// These values are identical on amd64 and arm64 Linux kernels.
	LinuxOpenWriteFlags uint64 = 0x1 | 0x2 | 0x40 | 0x200
)

var (
	metadataAddrs = map[netip.Addr]struct{}{
		netip.MustParseAddr("169.254.169.254"): {}, // AWS, GCP, Azure, DigitalOcean, OpenStack IMDS
		netip.MustParseAddr("169.254.170.2"):   {}, // AWS ECS task metadata
		netip.MustParseAddr("fd00:ec2::254"):   {}, // AWS IPv6 IMDS
		netip.MustParseAddr("100.100.100.200"): {}, // Alibaba Cloud metadata
	}
	azureWireServerAddr = netip.MustParseAddr("168.63.129.16")
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
)

// NormalizeWorkdir returns a cleaned POSIX container working directory,
// defaulting to "/workspace" when unset.
func NormalizeWorkdir(workdir string) string {
	trimmed := strings.TrimSpace(workdir)
	if trimmed == "" {
		return "/workspace"
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

// ClassifyNetworkConnect normalizes and classifies an outbound socket destination.
func ClassifyNetworkConnect(rawProto string, rawAddr string, port int) (proto string, addr string, scope string, keep bool) {
	if port <= 0 || port > 65535 {
		return "", "", "", false
	}

	proto = normalizeProtocol(rawProto)
	if proto == "" {
		return "", "", "", false
	}

	parsed, err := netip.ParseAddr(strings.TrimSpace(rawAddr))
	if err != nil {
		return "", "", "", false
	}
	parsed = parsed.Unmap()

	switch {
	case isMetadataEndpoint(parsed, port):
		scope = NetworkScopeMetadata
	case port == 53:
		scope = NetworkScopeDNS
	case parsed.IsLoopback() || parsed.IsUnspecified():
		scope = NetworkScopeLoopback
	case parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsMulticast() || cgnatPrefix.Contains(parsed):
		scope = NetworkScopePrivate
	default:
		scope = NetworkScopeExternal
	}

	return proto, parsed.String(), scope, true
}

func normalizeProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "tcp4", "tcp6":
		return "tcp"
	case "udp", "udp4", "udp6":
		return "udp"
	default:
		return ""
	}
}

func isMetadataEndpoint(addr netip.Addr, port int) bool {
	if _, ok := metadataAddrs[addr]; ok {
		return true
	}
	// Azure WireServer serves normal DNS on port 53 inside Azure/GHA runners,
	// while non-53 ports expose host/control metadata endpoints.
	return addr == azureWireServerAddr && port != 53
}

// FileDirHint identifies a security-relevant base directory observed in the
// kernel for relative open paths (e.g. chdir("/root/.ssh") + open("id_rsa")).
type FileDirHint uint64

const (
	FileDirHintNone FileDirHint = iota
	FileDirHintRoot
	FileDirHintEtc
	FileDirHintEtcSSH
	FileDirHintEtcCronD
	FileDirHintEtcSudoersD
	FileDirHintVarSpoolCron
	FileDirHintRunSecrets
	FileDirHintRootHome
	FileDirHintRootSSH
	FileDirHintRootAWS
	FileDirHintRootAzure
	FileDirHintRootKube
	FileDirHintRootGnuPG
	FileDirHintRootGCloud
	FileDirHintRootGH
	FileDirHintBin
	FileDirHintSbin
	FileDirHintUsrBin
	FileDirHintUsrSbin
	FileDirHintUsrLocalBin
	FileDirHintUsrLocalSbin
	FileDirHintOpt
	FileDirHintProcSelf
	FileDirHintSSH
	FileDirHintAWS
	FileDirHintAzure
	FileDirHintKube
	FileDirHintGnuPG
	FileDirHintGCloud
	FileDirHintGH
)

type fileDirHintRule struct {
	Hint          FileDirHint
	Base          string
	D0            string
	D1            string
	D2            string
	D1IsRoot      bool
	D2IsRoot      bool
	D3IsRoot      bool
	IsRoot        bool
	SensitiveRead bool
}

// Single source of truth for file classification and kernel BPF pre-filtering.
// Both ClassifyFileAccess and buildFileAccessProbes read from these tables so
// kernel capture and Go classification cannot drift.
var (
	sensitiveCredentialSegments = []string{
		".ssh",
		".aws",
		".azure",
		".kube",
		".gnupg",
	}

	sensitiveCredentialSubpathPrefixes = []string{
		".config/gcloud",
		".config/gh/hosts.yml",
		".docker/config.json",
		".cargo/credentials",
		".cargo/credentials.toml",
		".terraform.d/credentials.tfrc.json",
		".gem/credentials",
		".m2/settings.xml",
		".gradle/gradle.properties",
		".nuget/NuGet.Config",
	}

	sensitiveCredentialAbsoluteExact = []string{
		"/usr/local/cargo/credentials",
		"/usr/local/cargo/credentials.toml",
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/sudoers",
	}

	sensitiveCredentialAbsolutePrefixes = []string{
		"/run/secrets",
		"/var/run/secrets",
		"/etc/sudoers.d",
	}

	sensitiveCredentialOutsideWorkspaceBasenames = []string{
		".npmrc",
		".pypirc",
		".netrc",
		".git-credentials",
		".yarnrc.yml",
		".pnpmrc",
		".vault-token",
		".pgpass",
		".my.cnf",
	}

	sensitiveCredentialAlwaysBasenames = []string{
		".bash_history",
		".zsh_history",
	}

	systemPersistencePrefixes = []string{
		"/etc",
		"/bin",
		"/sbin",
		"/usr/bin",
		"/usr/sbin",
		"/usr/local/bin",
		"/usr/local/sbin",
		"/lib",
		"/lib64",
		"/usr/lib",
		"/usr/local/lib",
		"/boot",
		"/var/spool/cron",
		"/usr/local/cargo/bin",
	}

	homePersistenceBasenames = []string{
		".bashrc",
		".bash_profile",
		".bash_login",
		".bash_logout",
		".profile",
		".zshrc",
		".zprofile",
		".zshenv",
		".zlogin",
		".gitconfig",
	}

	homePersistenceSubpaths = []string{
		".local/bin",
		".cargo/bin",
		".cargo/config",
		".cargo/config.toml",
		".config/systemd/user",
		".config/autostart",
		".config/git",
	}

	sensitiveSystemExactPaths = []string{
		"/etc/passwd",
		"/etc/crontab",
	}

	sensitiveSystemPrefixes = []string{
		"/etc/ssh",
		"/etc/cron.d",
		"/etc/cron.daily",
		"/etc/cron.hourly",
		"/etc/cron.weekly",
		"/etc/cron.monthly",
		"/var/spool/cron",
	}

	outsideWorkspaceWriteAllowedPrefixes = []string{
		"/dev",
		"/tmp",
		"/var/tmp",
		"/proc/self/fd",
		"/proc/self/attr",
		"/proc/self/oom_score_adj",
		"/proc/self/setgroups",
		"/proc/self/uid_map",
		"/proc/self/gid_map",
		"/root/.npm",
		"/root/.cache",
	}

	cargoHomeRoots = []string{
		"/root/.cargo",
		"/usr/local/cargo",
	}

	cargoCacheSubdirs = []string{
		"registry",
		"git",
	}

	cargoCacheFilePrefixes = []string{
		".package-cache",
		".global-cache",
		"CACHEDIR.TAG",
	}

	fileDirHintRules = []fileDirHintRule{
		{Hint: FileDirHintEtcSSH, Base: "/etc/ssh", D0: "ssh", D1: "etc", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintEtcCronD, Base: "/etc/cron.d", D0: "cron.d", D1: "etc", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintEtcSudoersD, Base: "/etc/sudoers.d", D0: "sudoers.d", D1: "etc", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintVarSpoolCron, Base: "/var/spool/cron", D0: "cron", D1: "spool", D2: "var", D3IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRunSecrets, Base: "/run/secrets", D0: "secrets", D1: "run", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintEtc, Base: "/etc", D0: "etc", D1IsRoot: true},
		{Hint: FileDirHintRootSSH, Base: "/root/.ssh", D0: ".ssh", D1: "root", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootAWS, Base: "/root/.aws", D0: ".aws", D1: "root", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootAzure, Base: "/root/.azure", D0: ".azure", D1: "root", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootKube, Base: "/root/.kube", D0: ".kube", D1: "root", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootGnuPG, Base: "/root/.gnupg", D0: ".gnupg", D1: "root", D2IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootGCloud, Base: "/root/.config/gcloud", D0: "gcloud", D1: ".config", D2: "root", D3IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootGH, Base: "/root/.config/gh", D0: "gh", D1: ".config", D2: "root", D3IsRoot: true, SensitiveRead: true},
		{Hint: FileDirHintRootHome, Base: "/root", D0: "root", D1IsRoot: true},
		{Hint: FileDirHintUsrLocalBin, Base: "/usr/local/bin", D0: "bin", D1: "local", D2: "usr", D3IsRoot: true},
		{Hint: FileDirHintUsrLocalSbin, Base: "/usr/local/sbin", D0: "sbin", D1: "local", D2: "usr", D3IsRoot: true},
		{Hint: FileDirHintUsrBin, Base: "/usr/bin", D0: "bin", D1: "usr", D2IsRoot: true},
		{Hint: FileDirHintUsrSbin, Base: "/usr/sbin", D0: "sbin", D1: "usr", D2IsRoot: true},
		{Hint: FileDirHintBin, Base: "/bin", D0: "bin", D1IsRoot: true},
		{Hint: FileDirHintSbin, Base: "/sbin", D0: "sbin", D1IsRoot: true},
		{Hint: FileDirHintOpt, Base: "/opt", D0: "opt", D1IsRoot: true},
		{Hint: FileDirHintSSH, Base: ".ssh", D0: ".ssh", SensitiveRead: true},
		{Hint: FileDirHintAWS, Base: ".aws", D0: ".aws", SensitiveRead: true},
		{Hint: FileDirHintAzure, Base: ".azure", D0: ".azure", SensitiveRead: true},
		{Hint: FileDirHintKube, Base: ".kube", D0: ".kube", SensitiveRead: true},
		{Hint: FileDirHintGnuPG, Base: ".gnupg", D0: ".gnupg", SensitiveRead: true},
		{Hint: FileDirHintGCloud, Base: ".config/gcloud", D0: "gcloud", D1: ".config", SensitiveRead: true},
		{Hint: FileDirHintGH, Base: ".config/gh", D0: "gh", D1: ".config", SensitiveRead: true},
		{Hint: FileDirHintRoot, Base: "/", IsRoot: true},
	}
)

type bpfFileFilterSpec struct {
	// WriteSkipPrefixes are root-anchored prefixes safe to skip on raw writes in do_filp_open.
	WriteSkipPrefixes []string
	// AbsoluteReadPrefixes are absolute prefixes emitted on raw reads in do_filp_open.
	AbsoluteReadPrefixes []string
	// RootReadSkipPrefixes are benign cache sub-prefixes under /root/ skipped on raw reads.
	RootReadSkipPrefixes []string
	// ProcPIDReadEnabled emits /proc/<digit>... so /proc/<pid>/environ is captured for any PID.
	ProcPIDReadEnabled bool
	// RelativeDotPrefixes are dot-prefixed relative paths emitted by do_filp_open.
	RelativeDotPrefixes []string
	// SecurityOpenSensitiveBasenames are exact basenames (d0) emitted on read by security_file_open.
	SecurityOpenSensitiveBasenames []string
	// SecurityOpenSensitiveDirSegments are exact directory names (d0..d4) emitted on read by security_file_open.
	SecurityOpenSensitiveDirSegments []string
	// SecurityOpenSensitiveDirPrefixes are directory name prefixes emitted on read by security_file_open.
	SecurityOpenSensitiveDirPrefixes []string
	// DirHints maps CWD dentry chains to FileDirHint values for relative ENOENT opens in do_filp_open.
	DirHints []fileDirHintRule
}

func defaultBPFFileFilterSpec() bpfFileFilterSpec {
	writeSkip := []string{
		"/dev/",
		"/tmp/",
		"/var/tmp/",
		"/root/.npm/",
		"/root/.cache/",
	}
	for _, root := range cargoHomeRoots {
		for _, sub := range cargoCacheSubdirs {
			writeSkip = append(writeSkip, root+"/"+sub+"/")
		}
		// Do not pre-filter top-level Cargo cache-file prefixes (e.g. .global-cache*)
		// in BPF: a subdirectory like /usr/local/cargo/.global-cache-tools/tool is not
		// exempt and must reach Go classification; top-level lockfiles are low-volume
		// and dropped in ClassifyFileAccess.
	}

	absReads := []string{
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/passwd",
		"/etc/sudoers",
		"/etc/ssh",
		"/etc/cron",
		"/root/",
		"/home/",
		"/run/secrets",
		"/var/run/secrets",
		"/var/spool/cron",
		"/proc/self/environ",
		"/proc/thread-self/environ",
		"/usr/local/cargo/credentials",
	}

	rootReadSkip := []string{
		"/root/.npm/",
		"/root/.cache/",
	}
	for _, sub := range cargoCacheSubdirs {
		rootReadSkip = append(rootReadSkip, "/root/.cargo/"+sub+"/")
	}

	relDots := []string{".."}
	relDotSeen := map[string]struct{}{"..": {}}
	addRelDot := func(prefix string) {
		if !strings.HasPrefix(prefix, ".") {
			return
		}
		if _, ok := relDotSeen[prefix]; ok {
			return
		}
		relDotSeen[prefix] = struct{}{}
		relDots = append(relDots, prefix)
	}
	for _, seg := range sensitiveCredentialSegments {
		addRelDot(seg)
	}
	for _, sub := range sensitiveCredentialSubpathPrefixes {
		addRelDot(sub)
	}
	for _, base := range sensitiveCredentialOutsideWorkspaceBasenames {
		addRelDot(base)
	}
	for _, base := range sensitiveCredentialAlwaysBasenames {
		addRelDot(base)
	}

	basenames := []string{
		"environ",
		"passwd",
		"shadow",
		"gshadow",
		"sudoers",
		"crontab",
		"hosts.yml",
		"config.json",
		"credentials",
		"credentials.toml",
		"credentials.tfrc.json",
		"settings.xml",
		"gradle.properties",
		"NuGet.Config",
	}
	basenameSeen := map[string]struct{}{}
	for _, b := range basenames {
		basenameSeen[b] = struct{}{}
	}
	addBasename := func(b string) {
		if _, ok := basenameSeen[b]; ok {
			return
		}
		basenameSeen[b] = struct{}{}
		basenames = append(basenames, b)
	}
	for _, b := range sensitiveCredentialOutsideWorkspaceBasenames {
		addBasename(b)
	}
	for _, b := range sensitiveCredentialAlwaysBasenames {
		addBasename(b)
	}

	dirSegments := append([]string(nil), sensitiveCredentialSegments...)
	dirSegments = append(dirSegments, "gcloud", "gh", "secrets", "sudoers.d", "ssh")

	return bpfFileFilterSpec{
		WriteSkipPrefixes:                writeSkip,
		AbsoluteReadPrefixes:             absReads,
		RootReadSkipPrefixes:             rootReadSkip,
		ProcPIDReadEnabled:               true,
		RelativeDotPrefixes:              relDots,
		SecurityOpenSensitiveBasenames:   basenames,
		SecurityOpenSensitiveDirSegments: dirSegments,
		SecurityOpenSensitiveDirPrefixes: []string{"cron"},
		DirHints:                         fileDirHintRules,
	}
}

// ResolveFileDirHint prepends the kernel-observed base directory for a relative
// path when the raw open path was not absolute.
func ResolveFileDirHint(rawPath string, hint FileDirHint) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || hint == FileDirHintNone {
		return trimmed
	}
	if hint == FileDirHintProcSelf {
		return path.Clean(path.Join("/proc/self", trimmed))
	}
	for _, rule := range fileDirHintRules {
		if rule.Hint == hint {
			if rule.Base == "/" {
				return path.Clean("/" + trimmed)
			}
			return path.Clean(path.Join(rule.Base, trimmed))
		}
	}
	return trimmed
}

// ClassifyFileAccess normalizes an opened path and determines whether it is
// a security-relevant sensitive path access or a write outside the workspace.
func ClassifyFileAccess(rawPath string, flags uint64, workdir string) (cleanPath string, access string, scope string, keep bool) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", "", "", false
	}

	normWorkdir := NormalizeWorkdir(workdir)
	cleanPath = path.Clean(trimmed)
	if !strings.HasPrefix(cleanPath, "/") && (cleanPath == ".." || strings.HasPrefix(cleanPath, "../")) {
		if normWorkdir != "/" {
			cleanPath = path.Clean(path.Join(normWorkdir, cleanPath))
		}
	}

	isWrite := (flags & LinuxOpenWriteFlags) != 0
	access = FileAccessRead
	if isWrite {
		access = FileAccessWrite
	}

	inWorkspace := normWorkdir != "/" && isPathWithin(cleanPath, normWorkdir)

	if isSensitiveCredentialPath(cleanPath, inWorkspace) {
		return cleanPath, access, FileScopeSensitiveCredential, true
	}

	if isWrite && isPythonBytecodeCacheWrite(cleanPath) {
		return "", "", "", false
	}

	if isWrite && isSystemPersistencePath(cleanPath) {
		return cleanPath, FileAccessWrite, FileScopeSystemPersistence, true
	}

	if isSensitiveSystemPath(cleanPath) {
		return cleanPath, access, FileScopeSensitiveSystem, true
	}

	if isWrite && isOutsideWorkspaceWrite(cleanPath, inWorkspace) {
		return cleanPath, FileAccessWrite, FileScopeOutsideWorkspaceWrite, true
	}

	return "", "", "", false
}

func isSensitiveCredentialPath(cleanPath string, inWorkspace bool) bool {
	for _, seg := range sensitiveCredentialSegments {
		if hasPathSegment(cleanPath, seg) {
			return true
		}
	}

	for _, sub := range sensitiveCredentialSubpathPrefixes {
		if hasSubpath(cleanPath, sub) {
			return true
		}
	}

	for _, exact := range sensitiveCredentialAbsoluteExact {
		if cleanPath == exact {
			return true
		}
	}

	for _, prefix := range sensitiveCredentialAbsolutePrefixes {
		if isPathWithin(cleanPath, prefix) {
			return true
		}
	}

	base := path.Base(cleanPath)
	for _, b := range sensitiveCredentialAlwaysBasenames {
		if base == b {
			return true
		}
	}

	if !inWorkspace {
		for _, b := range sensitiveCredentialOutsideWorkspaceBasenames {
			if base == b {
				return true
			}
		}
	}

	if isSSHHostPrivateKeyPath(cleanPath) {
		return true
	}

	if isProcEnvironPath(cleanPath) {
		return true
	}

	return false
}

func isSSHHostPrivateKeyPath(cleanPath string) bool {
	if !isPathWithin(cleanPath, "/etc/ssh") {
		return false
	}
	base := path.Base(cleanPath)
	return strings.HasPrefix(base, "ssh_host_") && strings.HasSuffix(base, "_key")
}

func isSystemPersistencePath(cleanPath string) bool {
	for _, prefix := range systemPersistencePrefixes {
		if isPathWithin(cleanPath, prefix) {
			return true
		}
	}

	if cleanPath == "/usr/local/cargo/config" || cleanPath == "/usr/local/cargo/config.toml" {
		return true
	}

	if sub, ok := homeRelativeSubpath(cleanPath); ok {
		base := path.Base(sub)
		if !strings.Contains(sub, "/") {
			for _, b := range homePersistenceBasenames {
				if base == b {
					return true
				}
			}
		}
		for _, p := range homePersistenceSubpaths {
			if sub == p || strings.HasPrefix(sub, p+"/") {
				return true
			}
		}
	}

	return false
}

func isSensitiveSystemPath(cleanPath string) bool {
	for _, exact := range sensitiveSystemExactPaths {
		if cleanPath == exact {
			return true
		}
	}

	for _, prefix := range sensitiveSystemPrefixes {
		if isPathWithin(cleanPath, prefix) {
			return true
		}
	}

	return false
}

func isOutsideWorkspaceWrite(cleanPath string, inWorkspace bool) bool {
	if !strings.HasPrefix(cleanPath, "/") {
		return false
	}
	if inWorkspace {
		return false
	}

	for _, allowed := range outsideWorkspaceWriteAllowedPrefixes {
		if isPathWithin(cleanPath, allowed) {
			return false
		}
	}

	for _, cargoRoot := range cargoHomeRoots {
		if isCargoCachePath(cleanPath, cargoRoot) {
			return false
		}
	}

	if isHomeCacheWrite(cleanPath) {
		return false
	}

	return true
}

func isCargoCachePath(cleanPath string, cargoRoot string) bool {
	if !strings.HasPrefix(cleanPath, cargoRoot+"/") {
		return false
	}
	sub := strings.TrimPrefix(cleanPath, cargoRoot+"/")
	for _, dir := range cargoCacheSubdirs {
		if sub == dir || strings.HasPrefix(sub, dir+"/") {
			return true
		}
	}
	if !strings.Contains(sub, "/") {
		for _, prefix := range cargoCacheFilePrefixes {
			if strings.HasPrefix(sub, prefix) {
				return true
			}
		}
	}
	return false
}

func isPythonBytecodeCacheWrite(cleanPath string) bool {
	if !strings.HasPrefix(cleanPath, "/usr/local/lib/python") && !strings.HasPrefix(cleanPath, "/usr/lib/python") {
		return false
	}
	base := path.Base(cleanPath)
	if !strings.HasSuffix(base, ".pyc") && !strings.Contains(base, ".pyc.") {
		return false
	}
	return path.Base(path.Dir(cleanPath)) == "__pycache__"
}

func homeRelativeSubpath(cleanPath string) (string, bool) {
	if strings.HasPrefix(cleanPath, "/root/") {
		return strings.TrimPrefix(cleanPath, "/root/"), true
	}
	if strings.HasPrefix(cleanPath, "/home/") {
		rest := strings.TrimPrefix(cleanPath, "/home/")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 || slash == len(rest)-1 {
			return "", false
		}
		return rest[slash+1:], true
	}
	return "", false
}

func isHomeCacheWrite(cleanPath string) bool {
	if !strings.HasPrefix(cleanPath, "/home/") {
		return false
	}
	sub, ok := homeRelativeSubpath(cleanPath)
	if !ok {
		return false
	}
	for _, cacheDir := range []string{".npm", ".cache"} {
		if sub == cacheDir || strings.HasPrefix(sub, cacheDir+"/") {
			return true
		}
	}
	if strings.HasPrefix(sub, ".cargo/") {
		return isCargoCachePath("/home/_/"+sub, "/home/_/.cargo")
	}
	return false
}

func isProcEnvironPath(cleanPath string) bool {
	if cleanPath == "/proc/self/environ" || cleanPath == "/proc/thread-self/environ" {
		return true
	}
	if !strings.HasPrefix(cleanPath, "/proc/") || !strings.HasSuffix(cleanPath, "/environ") {
		return false
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(cleanPath, "/proc/"), "/environ")
	if middle == "" {
		return false
	}
	for i := 0; i < len(middle); i++ {
		if middle[i] < '0' || middle[i] > '9' {
			return false
		}
	}
	return true
}

func hasSubpath(cleanPath string, sub string) bool {
	if cleanPath == sub || strings.HasPrefix(cleanPath, sub+"/") {
		return true
	}
	needle := "/" + sub
	if strings.HasSuffix(cleanPath, needle) {
		return true
	}
	return strings.Contains(cleanPath, needle+"/")
}

func hasPathSegment(cleanPath string, segment string) bool {
	for _, part := range strings.Split(cleanPath, "/") {
		if part == segment {
			return true
		}
	}
	return false
}

func isPathWithin(candidate string, dir string) bool {
	if candidate == dir {
		return true
	}
	if dir == "/" {
		return strings.HasPrefix(candidate, "/")
	}
	return strings.HasPrefix(candidate, dir+"/")
}
