//go:build linux

package docker

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/room215/limier/internal/collector"
)

func TestManagerRunUsesStepScopedCollectorEvents(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skipf("cgroup v2 is unavailable: %v", err)
	}

	testPID := os.Getpid()
	binary := writeFakeDocker(t,
		`case "$1" in`,
		`  run|rm) exit 0 ;;`,
		`  inspect) printf "%d\n" `+strconv.Itoa(testPID)+`; exit 0 ;;`,
		`  exec) [ "$4" = "-c" ] || { printf "shell flag = %s, want -c\n" "$4" >&2; exit 99; }; /bin/sh -c "$5"; exit $? ;;`,
		`  *) exit 1 ;;`,
		`esac`,
	)

	runCollector := &fakeRunCollector{
		eventsByStep: map[string][]collector.Event{
			"exercise": {
				{
					Kind:    "process.exec",
					Command: "child-helper --ping",
				},
			},
		},
	}

	result, err := Manager{binary: binary}.Run(context.Background(), RunRequest{
		Side:      "candidate",
		RunIndex:  1,
		Image:     "alpine:3.20",
		Workdir:   "/workspace",
		Workspace: t.TempDir(),
		Steps: []Step{
			{Name: "exercise", Intent: "exercise", Command: "echo ok"},
		},
		EvidenceDir: t.TempDir(),
		Collector:   runCollector,
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(runCollector.startedSteps) != 1 {
		t.Fatalf("len(startedSteps) = %d, want 1", len(runCollector.startedSteps))
	}
	if got := runCollector.startedSteps[0].ContainerCgroupPath; got == "" {
		t.Fatal("ContainerCgroupPath = empty, want resolved cgroup path")
	}
	if len(result.Events) != 1 {
		t.Fatalf("len(result.Events) = %d, want 1", len(result.Events))
	}
	if got := result.Events[0].Command; got != "child-helper --ping" {
		t.Fatalf("event command = %q, want %q", got, "child-helper --ping")
	}
	if got := result.Events[0].Step; got != "exercise" {
		t.Fatalf("event step = %q, want %q", got, "exercise")
	}
	if result.EventsPath == "" {
		t.Fatal("EventsPath = empty, want evidence file path")
	}
	if !runCollector.closed {
		t.Fatal("collector.Close() was not called after Run()")
	}
}

func TestManagerRunSyncsBetweenStepsAndSkipsEmptyStepOnEarlyCollectorFailure(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skipf("cgroup v2 is unavailable: %v", err)
	}

	testPID := os.Getpid()
	binary := writeFakeDocker(t,
		`case "$1" in`,
		`  run|rm) exit 0 ;;`,
		`  inspect) printf "%d\n" `+strconv.Itoa(testPID)+`; exit 0 ;;`,
		`  exec) [ "$4" = "-c" ] || exit 99; /bin/sh -c "$5"; exit $? ;;`,
		`  *) exit 1 ;;`,
		`esac`,
	)

	syncCollector := &fakeSyncRunCollector{}
	res, err := Manager{binary: binary}.Run(context.Background(), RunRequest{
		Side:      "candidate",
		RunIndex:  1,
		Image:     "alpine:3.20",
		Workdir:   "/workspace",
		Workspace: t.TempDir(),
		Steps: []Step{
			{Name: "install", Intent: "install", Command: "echo install"},
			{Name: "exercise", Intent: "exercise", Command: "echo exercise"},
		},
		EvidenceDir: t.TempDir(),
		Collector:   syncCollector,
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(res.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2", len(res.Steps))
	}
	if syncCollector.prepareSyncCalls != 1 || syncCollector.waitSyncCalls != 1 {
		t.Fatalf("sync calls = (prepare=%d, wait=%d), want (1, 1) between steps", syncCollector.prepareSyncCalls, syncCollector.waitSyncCalls)
	}

	failingCollector := &fakeSyncRunCollector{failStep: "exercise"}
	failRes, err := Manager{binary: binary}.Run(context.Background(), RunRequest{
		Side:      "candidate",
		RunIndex:  1,
		Image:     "alpine:3.20",
		Workdir:   "/workspace",
		Workspace: t.TempDir(),
		Steps: []Step{
			{Name: "install", Intent: "install", Command: "echo install"},
			{Name: "exercise", Intent: "exercise", Command: "echo exercise"},
		},
		EvidenceDir: t.TempDir(),
		Collector:   failingCollector,
	})
	if err == nil {
		t.Fatal("Run() error = nil, want StartStepCapture error")
	}
	if len(failRes.Steps) != 1 || failRes.Steps[0].Name != "install" {
		t.Fatalf("Steps on early step 2 failure = %#v, want only completed step 1 (no empty StepResult)", failRes.Steps)
	}
	for _, evFile := range failRes.EvidenceFiles {
		if evFile == "" {
			t.Fatalf("EvidenceFiles contains empty path: %#v", failRes.EvidenceFiles)
		}
	}
}

type fakeSyncRunCollector struct {
	failStep         string
	prepareSyncCalls int
	waitSyncCalls    int
}

func (c *fakeSyncRunCollector) Close(context.Context) error { return nil }

func (c *fakeSyncRunCollector) StartStepCapture(_ context.Context, step collector.StepContext) (collector.StepCapture, error) {
	if c.failStep == step.Name {
		return nil, errors.New("collector start failed")
	}
	return &fakeSyncStepCapture{parent: c}, nil
}

type fakeSyncStepCapture struct {
	parent *fakeSyncRunCollector
}

func (c *fakeSyncStepCapture) PrepareSync() string {
	c.parent.prepareSyncCalls++
	return "sync-token-1"
}

func (c *fakeSyncStepCapture) WaitSync(context.Context) error {
	c.parent.waitSyncCalls++
	return nil
}

func (c *fakeSyncStepCapture) Finish(context.Context) ([]collector.Event, error) {
	return nil, nil
}

type fakeRunCollector struct {
	startedSteps []collector.StepContext
	eventsByStep map[string][]collector.Event
	closed       bool
}

func (c *fakeRunCollector) Close(context.Context) error {
	c.closed = true
	return nil
}

func (c *fakeRunCollector) StartStepCapture(_ context.Context, step collector.StepContext) (collector.StepCapture, error) {
	c.startedSteps = append(c.startedSteps, step)

	events := make([]collector.Event, 0, len(c.eventsByStep[step.Name]))
	for _, event := range c.eventsByStep[step.Name] {
		event.Step = step.Name
		if event.Timestamp.IsZero() {
			event.Timestamp = time.Unix(0, 1).UTC()
		}
		events = append(events, event)
	}

	return fakeStepCapture{events: events}, nil
}

type fakeStepCapture struct {
	events []collector.Event
}

func (c fakeStepCapture) Finish(context.Context) ([]collector.Event, error) {
	return c.events, nil
}
