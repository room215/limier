//go:build linux

package docker

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/room215/limier/internal/collector"
)

const (
	ebpfIntegrationEnv   = "LIMIER_EBPF_INTEGRATION"
	ebpfIntegrationImage = "alpine:3.20"
	ebpfSmokeMarker      = "LIMIER_EBPF_SMOKE"
)

func TestManagerCapturesDockerExecWithEBPF(t *testing.T) {
	if os.Getenv(ebpfIntegrationEnv) != "1" {
		t.Skip("set LIMIER_EBPF_INTEGRATION=1 to run the Docker and eBPF integration test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Docker and eBPF integration test must run as root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("locate docker: %v", err)
	}
	if _, err := exec.LookPath("bpftrace"); err != nil {
		t.Fatalf("locate bpftrace: %v", err)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Fatalf("cgroup v2 is required: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if output, err := exec.CommandContext(ctx, "docker", "image", "inspect", ebpfIntegrationImage).CombinedOutput(); err != nil {
		t.Fatalf("inspect Docker image %q: %v\n%s", ebpfIntegrationImage, err, output)
	}

	runCollector, err := collector.NewFactory().Start(collector.RunContext{
		Side:     "candidate",
		RunIndex: 1,
	})
	if err != nil {
		t.Fatalf("start eBPF collector: %v", err)
	}

	step2Cmd := strings.Join([]string{
		"/bin/busybox echo '" + ebpfSmokeMarker + " STEP2' >/dev/null",
		"cat /etc/passwd >/dev/null",
		"(cd /etc && cat shadow >/dev/null 2>&1 || true)",
		"cat /root/.ssh/id_rsa >/dev/null 2>&1 || true",
		"echo ok > /opt/limier-ebpf-write",
		"ln -sf /opt/limier-ebpf-symlink-write /tmp/limier-link && echo ok > /tmp/limier-link",
		"busybox nc -w 1 198.51.100.1 4444 </dev/null >/dev/null 2>&1 || true",
		"busybox nc -w 1 169.254.169.254 80 </dev/null >/dev/null 2>&1 || true",
		"busybox nslookup example.invalid 127.0.0.1 >/dev/null 2>&1 || true",
	}, "; ")

	result, err := NewManager("docker").Run(ctx, RunRequest{
		Side:        "candidate",
		RunIndex:    1,
		Image:       ebpfIntegrationImage,
		Workdir:     "/workspace",
		Workspace:   t.TempDir(),
		NetworkMode: "none",
		Steps: []Step{
			{
				Name:    "eBPF smoke",
				Intent:  "exercise",
				Command: "/bin/busybox echo " + ebpfSmokeMarker + " >/dev/null",
			},
			{
				Name:    "eBPF smoke step 2",
				Intent:  "exercise",
				Command: step2Cmd,
			},
		},
		EvidenceDir: t.TempDir(),
		Collector:   runCollector,
	})
	if err != nil {
		t.Fatalf("run Docker scenario with eBPF capture: %v", err)
	}

	if result.ExitCode != 0 {
		t.Fatalf("Docker eBPF smoke exit code = %d, steps = %#v", result.ExitCode, result.Steps)
	}

	var (
		foundStep1Exec    bool
		foundStep2Exec    bool
		foundStep2Argv    bool
		foundPasswdRead   bool
		foundShadowRead   bool
		foundSSHRead      bool
		foundOptWrite     bool
		foundSymlinkWrite bool
		foundExternalTCP  bool
		foundMetadataTCP  bool
		foundDNSUDP       bool
	)
	for _, event := range result.Events {
		switch event.Kind {
		case collector.EventKindProcessExec:
			if event.Step == "eBPF smoke" && strings.Contains(event.Command, ebpfSmokeMarker) && !strings.Contains(event.Command, ebpfSmokeMarker+" STEP2") {
				foundStep1Exec = true
			}
			if event.Step == "eBPF smoke step 2" && strings.Contains(event.Command, ebpfSmokeMarker+" STEP2") {
				foundStep2Exec = true
				if len(event.Argv) == 3 && event.Argv[1] == "echo" && event.Argv[2] == ebpfSmokeMarker+" STEP2" {
					foundStep2Argv = true
				}
			}
		case collector.EventKindFileAccess:
			if event.Step == "eBPF smoke" {
				t.Fatalf("unexpected file.access noise in step 1 (runc bootstrap should be filtered): %#v", event)
			}
			if event.Step != "eBPF smoke step 2" {
				continue
			}
			if event.Path == "/etc/passwd" && event.Access == collector.FileAccessRead && event.Scope == collector.FileScopeSensitiveSystem {
				foundPasswdRead = true
			}
			if event.Path == "/etc/shadow" && event.Access == collector.FileAccessRead && event.Scope == collector.FileScopeSensitiveCredential {
				foundShadowRead = true
			}
			if event.Path == "/root/.ssh/id_rsa" && event.Access == collector.FileAccessRead && event.Scope == collector.FileScopeSensitiveCredential {
				foundSSHRead = true
			}
			if event.Path == "/opt/limier-ebpf-write" && event.Access == collector.FileAccessWrite && event.Scope == collector.FileScopeOutsideWorkspaceWrite {
				foundOptWrite = true
			}
			if event.Path == "/opt/limier-ebpf-symlink-write" && event.Access == collector.FileAccessWrite && event.Scope == collector.FileScopeOutsideWorkspaceWrite {
				foundSymlinkWrite = true
			}
		case collector.EventKindNetworkConnect:
			if event.Step != "eBPF smoke step 2" {
				continue
			}
			if event.Protocol == "tcp" && event.Address == "198.51.100.1" && event.Port == 4444 && event.Scope == collector.NetworkScopeExternal {
				foundExternalTCP = true
			}
			if event.Protocol == "tcp" && event.Address == "169.254.169.254" && event.Port == 80 && event.Scope == collector.NetworkScopeMetadata {
				foundMetadataTCP = true
			}
			if event.Protocol == "udp" && event.Address == "127.0.0.1" && event.Port == 53 && event.Scope == collector.NetworkScopeDNS {
				foundDNSUDP = true
			}
		}
	}
	if !foundStep1Exec || !foundStep2Exec || !foundStep2Argv {
		t.Fatalf("captured events = %#v (steps = %#v), want process.exec events with preserved argv for both steps (step1=%t step2=%t argv=%t)", result.Events, result.Steps, foundStep1Exec, foundStep2Exec, foundStep2Argv)
	}
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	hasBTF := btfErr == nil
	if !foundPasswdRead || !foundSSHRead || !foundOptWrite || (hasBTF && (!foundShadowRead || !foundSymlinkWrite)) {
		t.Fatalf("captured events = %#v, want file.access events (btf=%t passwd=%t shadow=%t ssh=%t opt_write=%t symlink_write=%t)", result.Events, hasBTF, foundPasswdRead, foundShadowRead, foundSSHRead, foundOptWrite, foundSymlinkWrite)
	}
	if !foundExternalTCP || !foundMetadataTCP || (hasBTF && !foundDNSUDP) {
		t.Fatalf("captured events = %#v, want network.connect events (btf=%t external_tcp=%t metadata_tcp=%t dns_udp=%t)", result.Events, hasBTF, foundExternalTCP, foundMetadataTCP, foundDNSUDP)
	}
	if result.EventsPath == "" {
		t.Fatal("EventsPath is empty after capturing eBPF events")
	}
	if _, err := os.Stat(result.EventsPath); err != nil {
		t.Fatalf("stat persisted events %q: %v", result.EventsPath, err)
	}
}
