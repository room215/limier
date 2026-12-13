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
				Command: "/bin/busybox echo " + ebpfSmokeMarker + "_STEP2 >/dev/null",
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

	foundStep1 := false
	foundStep2 := false
	for _, event := range result.Events {
		if event.Kind != "process.exec" {
			continue
		}
		if event.Step == "eBPF smoke" && strings.Contains(event.Command, ebpfSmokeMarker) && !strings.Contains(event.Command, ebpfSmokeMarker+"_STEP2") {
			foundStep1 = true
		}
		if event.Step == "eBPF smoke step 2" && strings.Contains(event.Command, ebpfSmokeMarker+"_STEP2") {
			foundStep2 = true
		}
	}
	if !foundStep1 || !foundStep2 {
		t.Fatalf("captured events = %#v (steps = %#v), want process.exec events for both steps", result.Events, result.Steps)
	}
	if result.EventsPath == "" {
		t.Fatal("EventsPath is empty after capturing eBPF events")
	}
	if _, err := os.Stat(result.EventsPath); err != nil {
		t.Fatalf("stat persisted events %q: %v", result.EventsPath, err)
	}
}
