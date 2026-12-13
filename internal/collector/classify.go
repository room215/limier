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
	if hasPathSegment(cleanPath, ".ssh") ||
		hasPathSegment(cleanPath, ".aws") ||
		hasPathSegment(cleanPath, ".azure") ||
		hasPathSegment(cleanPath, ".kube") ||
		hasPathSegment(cleanPath, ".gnupg") {
		return true
	}

	if strings.Contains(cleanPath, "/.config/gcloud") ||
		cleanPath == ".config/gcloud" ||
		strings.HasPrefix(cleanPath, ".config/gcloud/") {
		return true
	}

	if strings.HasSuffix(cleanPath, "/.docker/config.json") || cleanPath == ".docker/config.json" {
		return true
	}

	if strings.HasSuffix(cleanPath, "/.cargo/credentials") ||
		strings.HasSuffix(cleanPath, "/.cargo/credentials.toml") ||
		cleanPath == "/usr/local/cargo/credentials" ||
		cleanPath == "/usr/local/cargo/credentials.toml" ||
		cleanPath == ".cargo/credentials" ||
		cleanPath == ".cargo/credentials.toml" {
		return true
	}

	if !inWorkspace {
		switch path.Base(cleanPath) {
		case ".npmrc", ".pypirc", ".netrc", ".git-credentials":
			return true
		}
	}

	if isPathWithin(cleanPath, "/run/secrets") || isPathWithin(cleanPath, "/var/run/secrets") {
		return true
	}

	switch cleanPath {
	case "/etc/shadow", "/etc/gshadow", "/etc/sudoers":
		return true
	}
	if isPathWithin(cleanPath, "/etc/sudoers.d") {
		return true
	}

	if isProcEnvironPath(cleanPath) {
		return true
	}

	return false
}

func isSystemPersistencePath(cleanPath string) bool {
	for _, prefix := range []string{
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
	} {
		if isPathWithin(cleanPath, prefix) {
			return true
		}
	}

	if isHomeDirPath(cleanPath) {
		switch path.Base(cleanPath) {
		case ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv":
			return true
		}
	}

	return false
}

func isSensitiveSystemPath(cleanPath string) bool {
	switch cleanPath {
	case "/etc/passwd", "/etc/crontab":
		return true
	}

	for _, prefix := range []string{
		"/etc/ssh",
		"/etc/cron.d",
		"/etc/cron.daily",
		"/etc/cron.hourly",
		"/etc/cron.weekly",
		"/etc/cron.monthly",
		"/var/spool/cron",
	} {
		if isPathWithin(cleanPath, prefix) {
			return true
		}
	}

	switch path.Base(cleanPath) {
	case ".bash_history", ".zsh_history":
		return true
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

	for _, allowed := range []string{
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
		"/root/.cargo",
		"/usr/local/cargo",
	} {
		if isPathWithin(cleanPath, allowed) {
			return false
		}
	}

	if isHomeCacheWrite(cleanPath) {
		return false
	}

	return true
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

func isHomeDirPath(cleanPath string) bool {
	return isPathWithin(cleanPath, "/root") || isPathWithin(cleanPath, "/home")
}

func isHomeCacheWrite(cleanPath string) bool {
	if !strings.HasPrefix(cleanPath, "/home/") {
		return false
	}
	// Match /home/<user>/.npm, /home/<user>/.cache, /home/<user>/.cargo
	rest := strings.TrimPrefix(cleanPath, "/home/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return false
	}
	sub := rest[slash+1:]
	for _, cacheDir := range []string{".npm", ".cache", ".cargo"} {
		if sub == cacheDir || strings.HasPrefix(sub, cacheDir+"/") {
			return true
		}
	}
	return false
}

func isProcEnvironPath(cleanPath string) bool {
	if cleanPath == "/proc/self/environ" {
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
