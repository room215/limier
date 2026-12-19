package collector

import (
	"context"
	"fmt"
	"time"
)

const (
	EventKindProcessExec    = "process.exec"
	EventKindNetworkConnect = "network.connect"
	EventKindFileAccess     = "file.access"

	NetworkScopeMetadata = "metadata"
	NetworkScopeDNS      = "dns"
	NetworkScopeLoopback = "loopback"
	NetworkScopePrivate  = "private"
	NetworkScopeExternal = "external"

	FileAccessRead  = "read"
	FileAccessWrite = "write"

	FileScopeSensitiveCredential   = "sensitive_credential"
	FileScopeSensitiveSystem       = "sensitive_system"
	FileScopeSystemPersistence     = "system_persistence_write"
	FileScopeOutsideWorkspaceWrite = "outside_workspace_write"
)

func DefaultSensors() []string {
	return []string{
		EventKindProcessExec,
		EventKindNetworkConnect,
		EventKindFileAccess,
	}
}

type Event struct {
	Kind       string    `json:"kind"`
	Step       string    `json:"step,omitempty"`
	Executable string    `json:"executable,omitempty"`
	Argv       []string  `json:"argv,omitempty"`
	Command    string    `json:"command,omitempty"`
	Process    string    `json:"process,omitempty"`
	Protocol   string    `json:"protocol,omitempty"`
	Address    string    `json:"address,omitempty"`
	Port       int       `json:"port,omitempty"`
	Path       string    `json:"path,omitempty"`
	Access     string    `json:"access,omitempty"`
	Scope      string    `json:"scope,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

type RunContext struct {
	Side     string
	RunIndex int
}

type StepContext struct {
	Name                string
	ContainerCgroupPath string
	Workdir             string
	KeepAlive           bool
}

type Factory interface {
	Start(RunContext) (RunCollector, error)
}

type RunCollector interface {
	StartStepCapture(context.Context, StepContext) (StepCapture, error)
	Close(context.Context) error
}

type StepCapture interface {
	Finish(context.Context) ([]Event, error)
}

// SyncableStepCapture is optionally implemented by persistent step captures that
// support an explicit in-cgroup synchronization marker between consecutive steps.
type SyncableStepCapture interface {
	StepCapture
	PrepareSync() string
	WaitSync(context.Context) error
}

type CaptureError struct {
	Op   string
	Step string
	Err  error
}

func (e *CaptureError) Error() string {
	if e == nil {
		return ""
	}
	if e.Step != "" {
		return fmt.Sprintf("%s for step %q: %v", e.Op, e.Step, e.Err)
	}
	return fmt.Sprintf("%s: %v", e.Op, e.Err)
}

func (e *CaptureError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func NewFactory() Factory {
	return newFactory()
}
