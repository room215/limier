//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	bpftraceReadyMarkerPrefix = "LIMIER_READY"
	bpftraceEventMarkerPrefix = "LIMIER_EVENT"
	bpftraceFieldMarkerPrefix = "LIMIER_FIELD"
	bpftraceEndMarkerPrefix   = "LIMIER_END"
	bpftraceSyncMarkerPrefix  = "LIMIER_SYNC"
	bpftraceStartTimeout      = 10 * time.Second
	bpftraceDrainGrace        = 250 * time.Millisecond
	bpftraceSyncedDrainGrace  = 50 * time.Millisecond
	bpftraceStderrLimit       = 64 * 1024
	bpftraceCommandLimit      = 64 * 1024
	bpftraceUnmatchedLimit    = 16
	// Stack-backed bpftrace releases, including Ubuntu's package, cap strings at 200 bytes.
	bpftracePortableMaxStringSize = "200"
)

type execProbeMode string

const (
	execProbeKprobeAMD64 execProbeMode = "kprobe-amd64"
	execProbeKprobeARM64 execProbeMode = "kprobe-arm64"
	execProbeTracepoint  execProbeMode = "tracepoint"
)

type fileProbeMode string

const (
	fileProbeFilpOpen    fileProbeMode = "do_filp_open"
	fileProbeKprobeAMD64 fileProbeMode = "kprobe-amd64"
	fileProbeKprobeARM64 fileProbeMode = "kprobe-arm64"
	fileProbeTracepoint  fileProbeMode = "tracepoint"
)

type probeConfig struct {
	execMode         execProbeMode
	hasTCPv4         bool
	hasTCPv6         bool
	hasInetDgramConn bool
	hasUDPConn4      bool
	hasUDPConn6      bool
	hasUDPSend4      bool
	hasUDPSend6      bool
	fileMode         fileProbeMode
	hasOpenKprobe    bool
	hasOpenat2Kprobe bool
}

func (p probeConfig) summary() string {
	return fmt.Sprintf(
		"exec=%s tcp4=%t tcp6=%t dgramconn=%t udpconn4=%t udpconn6=%t udpsend4=%t udpsend6=%t file=%s open=%t openat2=%t",
		p.execMode, p.hasTCPv4, p.hasTCPv6, p.hasInetDgramConn, p.hasUDPConn4, p.hasUDPConn6, p.hasUDPSend4, p.hasUDPSend6, p.fileMode, p.hasOpenKprobe, p.hasOpenat2Kprobe,
	)
}

type bpftraceFactory struct{}

type bpftraceRunCollector struct {
	binary  string
	mu      sync.Mutex
	session *bpftraceSession
}

type bpftraceSession struct {
	cgroupPath  string
	workdir     string
	scriptPath  string
	probes      probeConfig
	readyMarker string
	eventPrefix string
	fieldMarker string
	endMarker   string
	cmd         *exec.Cmd
	stderr      *limitedSyncBuffer
	waitDone    chan struct{}
	stdoutDone  chan struct{}
	readyCh     chan struct{}

	mu               sync.Mutex
	readyOnce        sync.Once
	readyWall        time.Time
	readyNsecs       int64
	hasReadyTS       bool
	capturing        bool
	stepShellStarted bool
	activeStep       string
	stepEvents       []Event
	unmatchedLines   []string
	syncToken        string
	syncCh           chan struct{}
	stepSynced       bool
	stdoutErr        error
	waitErr          error
	closed           bool
}

type bpftraceStepCapture struct {
	collector *bpftraceRunCollector
	session   *bpftraceSession
	stepName  string
}

func newFactory() Factory {
	return bpftraceFactory{}
}

func (bpftraceFactory) Start(RunContext) (RunCollector, error) {
	binary, err := exec.LookPath("bpftrace")
	if err != nil {
		return nil, &CaptureError{
			Op:  "start telemetry collector",
			Err: fmt.Errorf("locate bpftrace: %w", err),
		}
	}

	return &bpftraceRunCollector{
		binary: binary,
	}, nil
}

func (c *bpftraceRunCollector) StartStepCapture(ctx context.Context, step StepContext) (StepCapture, error) {
	if strings.TrimSpace(step.ContainerCgroupPath) == "" {
		return nil, &CaptureError{
			Op:   "start step capture",
			Step: step.Name,
			Err:  errors.New("container cgroup path is required"),
		}
	}

	workdir := NormalizeWorkdir(step.Workdir)

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.session != nil && (c.session.cgroupPath != step.ContainerCgroupPath || c.session.workdir != workdir) {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.session.stop(stopCtx)
		cancel()
		c.session = nil
	}

	if c.session == nil {
		session, err := startBpftraceSession(ctx, c.binary, step.ContainerCgroupPath, workdir)
		if err != nil {
			return nil, &CaptureError{
				Op:   "start step capture",
				Step: step.Name,
				Err:  err,
			}
		}
		c.session = session
	} else {
		select {
		case <-c.session.waitDone:
			err := c.session.commandWaitErr()
			stderr := strings.TrimSpace(c.session.stderr.String())
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = c.session.stop(stopCtx)
			cancel()
			c.session = nil
			if err == nil {
				return nil, &CaptureError{
					Op:   "start step capture",
					Step: step.Name,
					Err:  errors.New("bpftrace exited unexpectedly between steps"),
				}
			}
			return nil, &CaptureError{
				Op:   "start step capture",
				Step: step.Name,
				Err:  fmt.Errorf("bpftrace exited unexpectedly between steps: %w; stderr: %s", err, stderr),
			}
		default:
		}
	}

	c.session.beginStep(step.Name)
	return &bpftraceStepCapture{
		collector: c,
		session:   c.session,
		stepName:  step.Name,
	}, nil
}

func (c *bpftraceRunCollector) clearSession(target *bpftraceSession) {
	c.mu.Lock()
	if c.session == target {
		c.session = nil
	}
	c.mu.Unlock()
}

func (c *bpftraceRunCollector) Close(ctx context.Context) error {
	c.mu.Lock()
	session := c.session
	c.session = nil
	c.mu.Unlock()

	if session == nil {
		return nil
	}

	if err := session.stop(ctx); err != nil {
		return &CaptureError{
			Op:  "close telemetry collector",
			Err: err,
		}
	}

	return nil
}

func startBpftraceSession(ctx context.Context, binary string, cgroupPath string, workdir string) (*bpftraceSession, error) {
	nonce := randomTokenHex(8)
	readyMarker := bpftraceReadyMarkerPrefix + "_" + nonce
	eventMarker := bpftraceEventMarkerPrefix + "_" + nonce
	fieldMarker := bpftraceFieldMarkerPrefix + "_" + nonce
	endMarker := bpftraceEndMarkerPrefix + "_" + nonce
	eventPrefix := eventMarker + "\t"
	probes := detectProbeConfig()
	normWorkdir := NormalizeWorkdir(workdir)

	scriptFile, err := os.CreateTemp("", "limier-bpftrace-*.bt")
	if err != nil {
		return nil, fmt.Errorf("create bpftrace script: %w", err)
	}

	scriptPath := scriptFile.Name()
	if _, err := scriptFile.WriteString(buildBpftraceScript(cgroupPath, normWorkdir, readyMarker, eventMarker, fieldMarker, endMarker, probes)); err != nil {
		_ = scriptFile.Close()
		_ = os.Remove(scriptPath)
		return nil, fmt.Errorf("write bpftrace script %q: %w", scriptPath, err)
	}

	if err := scriptFile.Close(); err != nil {
		_ = os.Remove(scriptPath)
		return nil, fmt.Errorf("close bpftrace script %q: %w", scriptPath, err)
	}

	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		_ = os.Remove(scriptPath)
		return nil, fmt.Errorf("create bpftrace stdout pipe: %w", err)
	}

	// Use -B line so each complete printf+join event line flushes immediately over the pipe
	// without per-byte unbuffered write overhead.
	cmd := exec.Command(binary, "-q", "-B", "line", scriptPath)
	cmd.Env = append(os.Environ(), "BPFTRACE_MAX_STRLEN="+bpftracePortableMaxStringSize)
	cmd.Stdout = stdoutWriter

	session := &bpftraceSession{
		cgroupPath:  cgroupPath,
		workdir:     normWorkdir,
		scriptPath:  scriptPath,
		probes:      probes,
		readyMarker: readyMarker,
		eventPrefix: eventPrefix,
		fieldMarker: fieldMarker,
		endMarker:   endMarker,
		cmd:         cmd,
		stderr:      newLimitedSyncBuffer(bpftraceStderrLimit),
		waitDone:    make(chan struct{}),
		stdoutDone:  make(chan struct{}),
		readyCh:     make(chan struct{}),
	}
	cmd.Stderr = session.stderr

	if err := cmd.Start(); err != nil {
		_ = stdoutWriter.Close()
		_ = stdoutReader.Close()
		_ = os.Remove(scriptPath)
		return nil, fmt.Errorf("start bpftrace: %w", err)
	}
	// Close the parent's write end so stdoutReader receives EOF cleanly once bpftrace exits.
	_ = stdoutWriter.Close()

	session.readStdout(stdoutReader)

	go func() {
		err := cmd.Wait()
		session.mu.Lock()
		session.waitErr = err
		session.mu.Unlock()
		close(session.waitDone)
	}()

	startCtx, cancel := context.WithTimeout(ctx, bpftraceStartTimeout)
	defer cancel()

	if err := session.waitUntilReady(startCtx); err != nil {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = session.stop(stopCtx)
		stopCancel()
		return nil, err
	}

	return session, nil
}

func (c *bpftraceStepCapture) PrepareSync() string {
	token := bpftraceSyncMarkerPrefix + "_" + randomTokenHex(8)
	c.session.mu.Lock()
	c.session.syncToken = token
	c.session.syncCh = make(chan struct{})
	c.session.stepSynced = false
	c.session.mu.Unlock()
	return token
}

func (c *bpftraceStepCapture) WaitSync(ctx context.Context) error {
	c.session.mu.Lock()
	if c.session.stepSynced {
		c.session.mu.Unlock()
		return nil
	}
	syncCh := c.session.syncCh
	c.session.mu.Unlock()
	if syncCh == nil {
		return errors.New("sync barrier was not prepared")
	}

	select {
	case <-syncCh:
		return nil
	case <-c.session.waitDone:
		err := c.session.commandWaitErr()
		stderr := strings.TrimSpace(c.session.stderr.String())
		if err == nil {
			return errors.New("bpftrace exited before step sync completed")
		}
		return fmt.Errorf("bpftrace exited before step sync completed: %w; stderr: %s", err, stderr)
	case <-ctx.Done():
		// Keep s.syncToken intact until finishStep/beginStep so a late sync exec arriving
		// during Finish()'s drain is still suppressed rather than recorded as a step event.
		return fmt.Errorf("timed out waiting for step sync: %w", ctx.Err())
	}
}

func (c *bpftraceStepCapture) Finish(ctx context.Context) ([]Event, error) {
	if c == nil || c.session == nil {
		return nil, nil
	}

	c.session.mu.Lock()
	synced := c.session.stepSynced
	c.session.mu.Unlock()

	if synced {
		// Brief grace after the sync barrier so concurrently emitted events on older
		// per-CPU perf buffers finish arriving before closing the step window.
		drainErr := waitForBpftraceGrace(ctx, bpftraceSyncedDrainGrace, c.session.waitDone)

		select {
		case <-c.session.waitDone:
			select {
			case <-c.session.stdoutDone:
			case <-ctx.Done():
			}
			events, stdoutErr := c.session.finishStep()
			if c.collector != nil {
				c.collector.clearSession(c.session)
			}
			waitErr := c.session.commandWaitErr()
			stderr := strings.TrimSpace(c.session.stderr.String())
			if waitErr == nil {
				waitErr = errors.New("bpftrace exited unexpectedly during step")
			} else {
				waitErr = fmt.Errorf("bpftrace exited unexpectedly during step: %w; stderr: %s", waitErr, stderr)
			}
			return events, &CaptureError{
				Op:   "finish step capture",
				Step: c.stepName,
				Err:  errors.Join(drainErr, waitErr, stdoutErr),
			}
		default:
		}

		events, stdoutErr := c.session.finishStep()
		if err := errors.Join(drainErr, stdoutErr); err != nil {
			return events, &CaptureError{
				Op:   "finish step capture",
				Step: c.stepName,
				Err:  err,
			}
		}
		return events, nil
	}

	// Without a completed inter-step sync barrier (final step, failed step, or direct caller),
	// stop bpftrace and drain stdout completely so every buffered event is guaranteed captured.
	drainErr := waitForBpftraceGrace(ctx, bpftraceDrainGrace, c.session.waitDone)
	stopErr := c.session.stop(ctx)
	if c.collector != nil {
		c.collector.clearSession(c.session)
	}

	events, stdoutErr := c.session.finishStep()
	if err := errors.Join(drainErr, stopErr, stdoutErr); err != nil {
		return events, &CaptureError{
			Op:   "finish step capture",
			Step: c.stepName,
			Err:  err,
		}
	}

	return events, nil
}

func (s *bpftraceSession) beginStep(stepName string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.capturing = true
	s.stepShellStarted = false
	s.activeStep = stepName
	s.stepEvents = nil
	s.syncToken = ""
	s.syncCh = nil
	s.stepSynced = false
	s.stdoutErr = nil
}

func (s *bpftraceSession) finishStep() ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.capturing = false
	s.syncToken = ""
	s.syncCh = nil
	s.stepSynced = false

	events := make([]Event, len(s.stepEvents))
	copy(events, s.stepEvents)
	for i := range events {
		if events[i].Kind == EventKindProcessExec {
			events[i].Command = strings.TrimRight(events[i].Command, "\r\n")
		}
	}
	s.stepEvents = nil

	stdoutErr := s.stdoutErr
	s.stdoutErr = nil

	return events, stdoutErr
}

func waitForBpftraceGrace(ctx context.Context, duration time.Duration, waitDone <-chan struct{}) error {
	if duration <= 0 {
		return nil
	}

	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-waitDone:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for bpftrace output drain: %w", ctx.Err())
	}
}

func (s *bpftraceSession) waitUntilReady(ctx context.Context) error {
	select {
	case <-s.readyCh:
		return nil
	case <-s.waitDone:
		err := s.commandWaitErr()
		if err == nil {
			return errors.New("bpftrace exited before reporting readiness")
		}
		return fmt.Errorf("bpftrace exited before reporting readiness: %w; stderr: %s", err, strings.TrimSpace(s.stderr.String()))
	case <-ctx.Done():
		return fmt.Errorf("timed out waiting for bpftrace readiness: %w; stderr: %s", ctx.Err(), strings.TrimSpace(s.stderr.String()))
	}
}

func (s *bpftraceSession) stop(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	defer func() {
		_ = os.Remove(s.scriptPath)
	}()

	if s.cmd.Process == nil {
		return nil
	}

	if err := s.cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal bpftrace: %w", err)
	}

	var stopErr error
	select {
	case <-s.waitDone:
		err := s.commandWaitErr()
		if err != nil && !isInterruptExit(err) {
			stopErr = fmt.Errorf("wait for bpftrace: %w; stderr: %s", err, strings.TrimSpace(s.stderr.String()))
		}
	case <-ctx.Done():
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		<-s.waitDone
		err := s.commandWaitErr()
		if err != nil {
			stopErr = fmt.Errorf("wait for bpftrace after timeout: %w; stderr: %s", ctx.Err(), strings.TrimSpace(s.stderr.String()))
		}
	}

	select {
	case <-s.stdoutDone:
	case <-ctx.Done():
		if stopErr == nil {
			stopErr = fmt.Errorf("wait for bpftrace output: %w", ctx.Err())
		}
	}

	return stopErr
}

func (s *bpftraceSession) commandWaitErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.waitErr
}

func (s *bpftraceSession) readStdout(stdout io.ReadCloser) {
	go func() {
		defer close(s.stdoutDone)
		defer stdout.Close()

		scanner := bufio.NewScanner(stdout)
		buffer := make([]byte, 0, 128*1024)
		scanner.Buffer(buffer, 1024*1024)

		for scanner.Scan() {
			s.handleStdoutLine(scanner.Text())
		}

		if err := scanner.Err(); err != nil {
			s.mu.Lock()
			if s.stdoutErr == nil {
				s.stdoutErr = fmt.Errorf("read bpftrace stdout: %w", err)
			}
			s.mu.Unlock()
		}
	}()
}

func (s *bpftraceSession) handleStdoutLine(line string) {
	switch {
	case line == s.readyMarker || strings.HasPrefix(line, s.readyMarker+"\t"):
		s.recordReady(line)
	case s.endMarker != "" && line == s.endMarker:
		s.mu.Lock()
		s.capturing = false
		s.mu.Unlock()
	case strings.HasPrefix(line, s.eventPrefix):
		// Splitting on the per-session random eventPrefix safely separates multi-CPU interleaved
		// printf records without allowing untrusted argv content to forge event boundaries.
		segments := strings.Split(strings.TrimPrefix(line, s.eventPrefix), s.eventPrefix)
		for _, segment := range segments {
			if segment == "" {
				continue
			}

			event, keep, err := s.parseEvent(segment)
			if err != nil {
				s.mu.Lock()
				if s.capturing && s.stdoutErr == nil {
					s.stdoutErr = err
				}
				s.mu.Unlock()
				continue
			}
			if !keep {
				continue
			}

			s.mu.Lock()
			if s.capturing {
				if event.Kind == EventKindProcessExec && s.syncToken != "" && strings.Contains(event.Command, s.syncToken) {
					s.stepSynced = true
					if s.syncCh != nil {
						close(s.syncCh)
						s.syncCh = nil
					}
					s.mu.Unlock()
					continue
				}
				if event.Kind == EventKindProcessExec && !isRuncInitExec(event) {
					s.stepShellStarted = true
				}
				// Suppress runc's own UID lookup of /etc/passwd during container exec bootstrap
				// or sync-barrier teardown so it cannot mask a package reading /etc/passwd inside the step.
				if event.Kind == EventKindFileAccess &&
					event.Path == "/etc/passwd" &&
					event.Access == FileAccessRead &&
					event.Process == "runc:[2:INIT]" &&
					(!s.stepShellStarted || s.syncToken != "") {
					s.mu.Unlock()
					continue
				}
				event.Step = s.activeStep
				s.stepEvents = append(s.stepEvents, event)
			}
			s.mu.Unlock()
		}
	default:
		// Multi-line argv values from join(..., " ") appear as continuation lines without a prefix.
		s.mu.Lock()
		if s.capturing && len(s.stepEvents) > 0 && s.stepEvents[len(s.stepEvents)-1].Kind == EventKindProcessExec {
			last := &s.stepEvents[len(s.stepEvents)-1]
			if len(last.Command) < bpftraceCommandLimit {
				addition := "\n" + line
				remaining := bpftraceCommandLimit - len(last.Command)
				if len(addition) > remaining {
					addition = addition[:remaining]
				}
				last.Command += addition
			}
		} else if strings.TrimSpace(line) != "" && len(s.unmatchedLines) < bpftraceUnmatchedLimit {
			s.unmatchedLines = append(s.unmatchedLines, line)
		}
		s.mu.Unlock()
	}
}

func (s *bpftraceSession) diagnosticSummary() string {
	if s == nil {
		return "session=<nil>"
	}
	s.mu.Lock()
	unmatched := append([]string(nil), s.unmatchedLines...)
	s.mu.Unlock()
	stderr := ""
	if s.stderr != nil {
		stderr = strings.TrimSpace(s.stderr.String())
	}
	return fmt.Sprintf("probes=(%s) stderr=%q unmatched_stdout=%q", s.probes.summary(), stderr, unmatched)
}

func (s *bpftraceSession) recordReady(line string) {
	s.readyOnce.Do(func() {
		now := time.Now().UTC()
		if rawNsecs, ok := strings.CutPrefix(line, s.readyMarker+"\t"); ok {
			if nsecs, err := strconv.ParseInt(strings.TrimSpace(rawNsecs), 10, 64); err == nil {
				s.mu.Lock()
				s.readyWall = now
				s.readyNsecs = nsecs
				s.hasReadyTS = true
				s.mu.Unlock()
			}
		}
		close(s.readyCh)
	})
}

func (s *bpftraceSession) parseEvent(payload string) (Event, bool, error) {
	s.mu.Lock()
	hasReadyTS := s.hasReadyTS
	readyWall := s.readyWall
	readyNsecs := s.readyNsecs
	s.mu.Unlock()

	return parseBpftraceEvent(payload, s.workdir, s.fieldMarker, hasReadyTS, readyWall, readyNsecs)
}

func parseBpftraceEvent(line string, workdir string, fieldMarker string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	recordType, rest, ok := strings.Cut(line, "\t")
	if !ok {
		return Event{}, false, fmt.Errorf("parse bpftrace event %q: missing event type separator", line)
	}

	switch recordType {
	case "exec":
		return parseBpftraceExecEvent(rest, hasReadyTS, readyWall, readyNsecs)
	case "net":
		return parseBpftraceNetEvent(rest, hasReadyTS, readyWall, readyNsecs)
	case "file":
		return parseBpftraceFileEvent(rest, workdir, fieldMarker, hasReadyTS, readyWall, readyNsecs)
	default:
		return Event{}, false, fmt.Errorf("parse bpftrace event %q: unknown record type %q", line, recordType)
	}
}

func resolveEventTimestamp(rawNsecs string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (time.Time, error) {
	nsecs, err := strconv.ParseInt(strings.TrimSpace(rawNsecs), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse bpftrace timestamp %q: %w", rawNsecs, err)
	}
	if hasReadyTS {
		return readyWall.Add(time.Duration(nsecs - readyNsecs)).UTC(), nil
	}
	return time.Now().UTC(), nil
}

func parseBpftraceExecEvent(rest string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	parts := strings.SplitN(rest, "\t", 3)
	if len(parts) < 2 {
		return Event{}, false, fmt.Errorf("parse bpftrace exec event %q: expected timestamp and command", rest)
	}

	timestamp, err := resolveEventTimestamp(parts[0], hasReadyTS, readyWall, readyNsecs)
	if err != nil {
		return Event{}, false, err
	}

	var executable string
	var argv string
	if len(parts) == 3 {
		executable = strings.TrimSpace(parts[1])
		argv = strings.TrimSpace(parts[2])
	} else {
		argv = strings.TrimSpace(parts[1])
	}

	return Event{
		Kind:       EventKindProcessExec,
		Executable: executable,
		Command:    formatExecCommand(executable, argv),
		Timestamp:  timestamp,
	}, true, nil
}

func parseBpftraceNetEvent(rest string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	// Format: <nsecs>\t<proto>\t<ip>\t<port>\t<comm>
	// Kernel-controlled fields come before comm so untrusted comm cannot shift address/port fields.
	parts := strings.SplitN(rest, "\t", 5)
	if len(parts) < 4 {
		return Event{}, false, fmt.Errorf("parse bpftrace net event %q: expected timestamp, protocol, address, and port", rest)
	}

	timestamp, err := resolveEventTimestamp(parts[0], hasReadyTS, readyWall, readyNsecs)
	if err != nil {
		return Event{}, false, err
	}

	port, err := strconv.Atoi(strings.TrimSpace(parts[3]))
	if err != nil {
		return Event{}, false, fmt.Errorf("parse bpftrace net port %q: %w", parts[3], err)
	}

	proto, addr, scope, keep := ClassifyNetworkConnect(parts[1], parts[2], port)
	if !keep {
		return Event{}, false, nil
	}

	process := ""
	if len(parts) == 5 {
		process = sanitizeProcessName(parts[4])
	}

	return Event{
		Kind:      EventKindNetworkConnect,
		Process:   process,
		Protocol:  proto,
		Address:   addr,
		Port:      port,
		Scope:     scope,
		Timestamp: timestamp,
	}, true, nil
}

func parseBpftraceFileEvent(rest string, workdir string, fieldMarker string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	// Format: <nsecs>\t<flags>\t<comm>\t<fieldMarker>\t<path>
	parts := strings.SplitN(rest, "\t", 3)
	if len(parts) < 3 {
		return Event{}, false, fmt.Errorf("parse bpftrace file event %q: expected timestamp, flags, and payload", rest)
	}

	timestamp, err := resolveEventTimestamp(parts[0], hasReadyTS, readyWall, readyNsecs)
	if err != nil {
		return Event{}, false, err
	}

	flags, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return Event{}, false, fmt.Errorf("parse bpftrace file flags %q: %w", parts[1], err)
	}

	var rawComm string
	var rawPath string
	if fieldMarker != "" {
		sep := "\t" + fieldMarker + "\t"
		commPart, pathPart, ok := strings.Cut(parts[2], sep)
		if !ok {
			return Event{}, false, fmt.Errorf("parse bpftrace file event %q: missing field separator", rest)
		}
		rawComm = commPart
		rawPath = pathPart
	} else {
		commPart, pathPart, ok := strings.Cut(parts[2], "\t")
		if !ok {
			return Event{}, false, fmt.Errorf("parse bpftrace file event %q: missing path field", rest)
		}
		rawComm = commPart
		rawPath = pathPart
	}

	cleanPath, access, scope, keep := ClassifyFileAccess(rawPath, flags, workdir)
	if !keep {
		return Event{}, false, nil
	}

	return Event{
		Kind:      EventKindFileAccess,
		Process:   sanitizeProcessName(rawComm),
		Path:      cleanPath,
		Access:    access,
		Scope:     scope,
		Timestamp: timestamp,
	}, true, nil
}

func sanitizeProcessName(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	return strings.TrimSpace(cleaned)
}

func isRuncInitExec(event Event) bool {
	return strings.HasPrefix(event.Executable, "/proc/self/fd/") && strings.Contains(event.Command, "[argv: runc init]")
}

func formatExecCommand(executable string, argv string) string {
	if executable == "" {
		return argv
	}
	if argv == "" {
		return executable
	}

	firstArg := argv
	if space := strings.IndexAny(argv, " \t"); space >= 0 {
		firstArg = argv[:space]
	}

	if firstArg == executable {
		return argv
	}

	if !strings.Contains(firstArg, "/") && isStandardExecDir(filepath.Dir(executable)) && filepath.Base(executable) == firstArg {
		return argv
	}

	return fmt.Sprintf("%s [argv: %s]", executable, argv)
}

func isStandardExecDir(dir string) bool {
	switch dir {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin":
		return true
	default:
		return false
	}
}

func detectProbeConfig() probeConfig {
	cfg := probeConfig{
		execMode: execProbeTracepoint,
		fileMode: fileProbeTracepoint,
	}

	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return cfg
	}

	switch runtime.GOARCH {
	case "amd64":
		if kernelHasSymbols("__x64_sys_execve", "__x64_sys_execveat") {
			cfg.execMode = execProbeKprobeAMD64
		}
	case "arm64":
		if kernelHasSymbols("__arm64_sys_execve", "__arm64_sys_execveat") {
			cfg.execMode = execProbeKprobeARM64
		}
	}

	cfg.hasTCPv4 = kernelHasSymbols("tcp_v4_connect")
	cfg.hasTCPv6 = kernelHasSymbols("tcp_v6_connect")
	cfg.hasInetDgramConn = kernelHasSymbols("inet_dgram_connect")
	if !cfg.hasInetDgramConn {
		cfg.hasUDPConn4 = kernelHasSymbols("ip4_datagram_connect")
		cfg.hasUDPConn6 = kernelHasSymbols("ip6_datagram_connect")
	}
	cfg.hasUDPSend4 = kernelHasSymbols("udp_sendmsg")
	cfg.hasUDPSend6 = kernelHasSymbols("udpv6_sendmsg")

	switch {
	case kernelHasSymbols("do_filp_open"):
		cfg.fileMode = fileProbeFilpOpen
	case runtime.GOARCH == "amd64" && kernelHasSymbols("__x64_sys_openat"):
		cfg.fileMode = fileProbeKprobeAMD64
		cfg.hasOpenKprobe = kernelHasSymbols("__x64_sys_open")
		cfg.hasOpenat2Kprobe = kernelHasSymbols("__x64_sys_openat2")
	case runtime.GOARCH == "arm64" && kernelHasSymbols("__arm64_sys_openat"):
		cfg.fileMode = fileProbeKprobeARM64
		cfg.hasOpenat2Kprobe = kernelHasSymbols("__arm64_sys_openat2")
	}

	return cfg
}

func kernelHasSymbols(symbols ...string) bool {
	if len(symbols) == 0 {
		return true
	}

	for _, path := range []string{
		"/sys/kernel/tracing/available_filter_functions",
		"/sys/kernel/debug/tracing/available_filter_functions",
	} {
		if found, ok := fileHasKernelSymbols(path, 0, symbols); ok && found {
			return true
		}
	}

	found, ok := fileHasKernelSymbols("/proc/kallsyms", 2, symbols)
	return ok && found
}

func fileHasKernelSymbols(path string, fieldIndex int, symbols []string) (bool, bool) {
	file, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer file.Close()

	return readerHasKernelSymbols(file, fieldIndex, symbols), true
}

func readerHasKernelSymbols(r io.Reader, fieldIndex int, symbols []string) bool {
	remaining := make(map[string]struct{}, len(symbols))
	for _, symbol := range symbols {
		remaining[symbol] = struct{}{}
	}

	scanner := bufio.NewScanner(r)
	buffer := make([]byte, 0, 64*1024)
	scanner.Buffer(buffer, 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) <= fieldIndex {
			continue
		}
		if _, ok := remaining[fields[fieldIndex]]; ok {
			delete(remaining, fields[fieldIndex])
			if len(remaining) == 0 {
				return true
			}
		}
	}

	return false
}

func buildBpftraceScript(cgroupPath string, workdir string, readyMarker string, eventMarker string, fieldMarker string, endMarker string, probes probeConfig) string {
	execProbes := buildExecProbes(cgroupPath, eventMarker, probes.execMode)
	netProbes := buildNetworkProbes(cgroupPath, eventMarker, probes)
	fileProbes := buildFileAccessProbes(cgroupPath, workdir, eventMarker, fieldMarker, probes)

	return fmt.Sprintf(`%s

%s

%s

interval:ms:50
/@limier_ready == 0/
{
  @limier_ready = 1;
  printf("%s\t%%llu\n", nsecs);
}

END
{
  printf("%s\n");
  clear(@limier_ready);
}
`, execProbes, netProbes, fileProbes, readyMarker, endMarker)
}

func buildExecProbes(cgroupPath string, eventMarker string, probeMode execProbeMode) string {
	switch probeMode {
	case execProbeKprobeAMD64:
		// Prefer syscall-wrapper kprobes over syscalls:sys_enter_execve* tracepoints:
		// Ubuntu 7.0 (e.g. 7.0.0-1020-azure) and Linux 7.1.6+ carry a perf_syscall_enter()
		// regression that restricts faultable syscall-enter tracepoints to CPU 0 only.
		return fmt.Sprintf(`kprobe:__x64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\texec\t%%llu\t%%s\t", nsecs, str(uptr($regs->di)));
  join(uptr($regs->si), " ");
}

kprobe:__x64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\texec\t%%llu\t%%s\t", nsecs, str(uptr($regs->si)));
  join(uptr($regs->dx), " ");
}`, cgroupPath, eventMarker, cgroupPath, eventMarker)
	case execProbeKprobeARM64:
		return fmt.Sprintf(`kprobe:__arm64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\texec\t%%llu\t%%s\t", nsecs, str(uptr($regs->regs[0])));
  join(uptr($regs->regs[1]), " ");
}

kprobe:__arm64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\texec\t%%llu\t%%s\t", nsecs, str(uptr($regs->regs[1])));
  join(uptr($regs->regs[2]), " ");
}`, cgroupPath, eventMarker, cgroupPath, eventMarker)
	default:
		return fmt.Sprintf(`tracepoint:syscalls:sys_enter_execve,
tracepoint:syscalls:sys_enter_execveat
/cgroup == cgroupid(%q)/
{
  printf("%s\texec\t%%llu\t%%s\t", nsecs, str(args.filename));
  join(args.argv, " ");
}`, cgroupPath, eventMarker)
	}
}

func buildNetworkProbes(cgroupPath string, eventMarker string, probes probeConfig) string {
	var sections []string

	if probes.hasTCPv4 {
		sections = append(sections, fmt.Sprintf(`kprobe:tcp_v4_connect
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $sa = (struct sockaddr_in *)arg1;
    if ($sa->sin_family == 2) {
      $p = (uint64)$sa->sin_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\ttcp\t%%s\t%%llu\t%%s\n", nsecs, ntop(2, $sa->sin_addr.s_addr), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if probes.hasInetDgramConn {
		// inet_dgram_connect handles both AF_INET and AF_INET6 datagram connect()
		// before transport-specific hooks, regardless of udp_prot.connect internals.
		sections = append(sections, fmt.Sprintf(`kprobe:inet_dgram_connect
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0 && arg2 >= 16) {
    $fam = *(uint16 *)kptr(arg1);
    if ($fam == 2) {
      $sa = (struct sockaddr_in *)arg1;
      $p = (uint64)$sa->sin_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(2, $sa->sin_addr.s_addr), $port, comm);
      }
    } else if ($fam == 10 && arg2 >= 28) {
      $sa6 = (struct sockaddr_in6 *)arg1;
      $p = (uint64)$sa6->sin6_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(10, $sa6->sin6_addr.in6_u.u6_addr8), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker, eventMarker))
	}

	if probes.hasUDPConn4 {
		sections = append(sections, fmt.Sprintf(`kprobe:ip4_datagram_connect
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $sa = (struct sockaddr_in *)arg1;
    if ($sa->sin_family == 2) {
      $p = (uint64)$sa->sin_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(2, $sa->sin_addr.s_addr), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if probes.hasUDPSend4 {
		sections = append(sections, fmt.Sprintf(`kprobe:udp_sendmsg
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $msg = (struct msghdr *)arg1;
    if ((uint64)$msg->msg_name != 0 && $msg->msg_namelen >= 16) {
      $sa = (struct sockaddr_in *)$msg->msg_name;
      if ($sa->sin_family == 2) {
        $p = (uint64)$sa->sin_port;
        $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
        if ($port > 0) {
          printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(2, $sa->sin_addr.s_addr), $port, comm);
        }
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if probes.hasTCPv6 {
		sections = append(sections, fmt.Sprintf(`kprobe:tcp_v6_connect
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $sa6 = (struct sockaddr_in6 *)arg1;
    if ($sa6->sin6_family == 10) {
      $p = (uint64)$sa6->sin6_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\ttcp\t%%s\t%%llu\t%%s\n", nsecs, ntop(10, $sa6->sin6_addr.in6_u.u6_addr8), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if probes.hasUDPConn6 {
		sections = append(sections, fmt.Sprintf(`kprobe:ip6_datagram_connect
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $sa6 = (struct sockaddr_in6 *)arg1;
    if ($sa6->sin6_family == 10) {
      $p = (uint64)$sa6->sin6_port;
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(10, $sa6->sin6_addr.in6_u.u6_addr8), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if probes.hasUDPSend6 {
		sections = append(sections, fmt.Sprintf(`kprobe:udpv6_sendmsg
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0) {
    $msg = (struct msghdr *)arg1;
    if ((uint64)$msg->msg_name != 0 && $msg->msg_namelen >= 28) {
      $sa6 = (struct sockaddr_in6 *)$msg->msg_name;
      if ($sa6->sin6_family == 10) {
        $p = (uint64)$sa6->sin6_port;
        $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
        if ($port > 0) {
          printf("%s\tnet\t%%llu\tudp\t%%s\t%%llu\t%%s\n", nsecs, ntop(10, $sa6->sin6_addr.in6_u.u6_addr8), $port, comm);
        }
      }
    }
  }
}`, cgroupPath, eventMarker))
	}

	if len(sections) == 0 {
		// Non-BTF fallback using raw POSIX sockaddr_in offsets.
		return fmt.Sprintf(`tracepoint:syscalls:sys_enter_connect
/cgroup == cgroupid(%q)/
{
  if (args.addrlen >= 16 && (uint64)args.uservaddr != 0) {
    $family = *(uint16 *)uptr(args.uservaddr);
    if ($family == 2) {
      $p = (uint64)(*(uint16 *)uptr((uint64)args.uservaddr + 2));
      $port = (($p >> 8) & 0xff) | (($p & 0xff) << 8);
      if ($port > 0) {
        printf("%s\tnet\t%%llu\ttcp\t%%s\t%%llu\t%%s\n", nsecs, ntop(2, *(uint32 *)uptr((uint64)args.uservaddr + 4)), $port, comm);
      }
    }
  }
}`, cgroupPath, eventMarker)
	}

	return strings.Join(sections, "\n\n")
}

func buildFileAccessProbes(cgroupPath string, workdir string, eventMarker string, fieldMarker string, probes probeConfig) string {
	normWorkdir := NormalizeWorkdir(workdir)

	buildBody := func(ptrFn string) string {
		match := func(prefix string) string {
			return bpfPrefixMatch("$addr", ptrFn, prefix)
		}

		workdirSkip := ""
		workdirTraversal := ""
		if normWorkdir != "/" {
			workdirSkip = fmt.Sprintf("if (%s && !(%s)) { $skip = 1; }\n        else ", match(normWorkdir+"/"), match(normWorkdir+"/.."))
			workdirTraversal = fmt.Sprintf("\n      if ($emit == 0 && %s) {\n        $emit = 1;\n      }", match(normWorkdir+"/.."))
		}

		// Filter paths using scalar integer prefix loads so the probe never allocates
		// a second 200-byte string on the 512-byte BPF stack; str(...) is called once
		// inside printf only for matching events.
		return fmt.Sprintf(`  if ($addr != 0) {
    $b0 = *(uint8 *)%s($addr);
    $emit = 0;
    if ($b0 == 0x2f) {
      $w0 = *(uint32 *)%s($addr);
      if (($flags & %d) != 0) {
        $skip = 0;
        %sif (%s) { $skip = 1; }
        else if (%s) { $skip = 1; }
        else if (%s) { $skip = 1; }
        else if ($w0 == 0x%x && (%s || %s || (%s && !(%s)))) { $skip = 1; }
        else if ($w0 == 0x%x && %s && !(%s)) { $skip = 1; }
        if ($skip == 0) {
          $emit = 1;
        }
      }
      if ($emit == 0) {
        if ($w0 == 0x%x) {
          if (%s || %s || %s || %s || %s || %s) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s && !(%s) && !(%s) && (!(%s) || %s)) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s || %s) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s || %s) {
            $emit = 1;
          }
        } else if ($w0 == 0x%x) {
          if (%s) {
            $emit = 1;
          }
        }
      }%s
    } else if ($b0 == 0x2e) {
      if (%s || %s || %s || %s || %s || %s || %s || %s || %s || %s || %s || %s || %s) {
        $emit = 1;
      }
    }
    if ($emit == 1) {
      printf("%s\tfile\t%%llu\t%%llu\t%%s\t%s\t%%s\n", nsecs, $flags, comm, str(%s($addr)));
    }
  }`,
			ptrFn, ptrFn, LinuxOpenWriteFlags,
			workdirSkip,
			match("/dev/"),
			match("/tmp/"),
			match("/var/tmp/"),
			leUint32("/roo"), match("/root/.npm/"), match("/root/.cache/"), match("/root/.cargo/"), match("/root/.cargo/credentials"),
			leUint32("/usr"), match("/usr/local/cargo/"), match("/usr/local/cargo/credentials"),
			leUint32("/etc"), match("/etc/shadow"), match("/etc/gshadow"), match("/etc/passwd"), match("/etc/sudoers"), match("/etc/ssh"), match("/etc/cron"),
			leUint32("/roo"), match("/root/"), match("/root/.npm/"), match("/root/.cache/"), match("/root/.cargo/"), match("/root/.cargo/credentials"),
			leUint32("/hom"), match("/home/"),
			leUint32("/run"), match("/run/secrets"),
			leUint32("/var"), match("/var/run/secrets"), match("/var/spool/cron"),
			leUint32("/pro"), match("/proc/self/environ"), match("/proc/1/environ"),
			leUint32("/usr"), match("/usr/local/cargo/credentials"),
			workdirTraversal,
			match(".."), match(".ssh"), match(".aws"), match(".azure"), match(".kube"), match(".gnupg"), match(".docker"),
			match(".config/gcloud"), match(".cargo/credentials"), match(".npmrc"), match(".pypirc"), match(".netrc"), match(".git-credentials"),
			eventMarker, fieldMarker, ptrFn,
		)
	}

	switch probes.fileMode {
	case fileProbeFilpOpen:
		// Hook do_filp_open so open, openat, openat2, and creat all flow through one
		// kernel-memory probe that is architecture-independent and immune to the Linux 7.0
		// syscall-enter tracepoint CPU 0 restriction.
		return fmt.Sprintf(`kprobe:do_filp_open
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0 && arg2 != 0) {
    $fn = (struct filename *)arg1;
    $op = (struct open_flags *)arg2;
    $addr = (uint64)$fn->name;
    $flags = (uint64)(uint32)$op->open_flag;
%s
  }
}`, cgroupPath, buildBody("kptr"))
	case fileProbeKprobeAMD64:
		body := buildBody("uptr")
		sections := []string{
			fmt.Sprintf(`kprobe:__x64_sys_openat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $addr = (uint64)$regs->si;
  $flags = (uint64)(uint32)$regs->dx;
%s
}`, cgroupPath, body),
		}
		if probes.hasOpenKprobe {
			sections = append(sections, fmt.Sprintf(`kprobe:__x64_sys_open
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $addr = (uint64)$regs->di;
  $flags = (uint64)(uint32)$regs->si;
%s
}`, cgroupPath, body))
		}
		if probes.hasOpenat2Kprobe {
			sections = append(sections, fmt.Sprintf(`kprobe:__x64_sys_openat2
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $addr = (uint64)$regs->si;
  $how = (uint64)$regs->dx;
  $flags = (uint64)0;
  if ($how != 0) {
    $flags = *(uint64 *)uptr($how);
  }
%s
}`, cgroupPath, body))
		}
		return strings.Join(sections, "\n\n")
	case fileProbeKprobeARM64:
		body := buildBody("uptr")
		sections := []string{
			fmt.Sprintf(`kprobe:__arm64_sys_openat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $addr = (uint64)$regs->regs[1];
  $flags = (uint64)(uint32)$regs->regs[2];
%s
}`, cgroupPath, body),
		}
		if probes.hasOpenat2Kprobe {
			sections = append(sections, fmt.Sprintf(`kprobe:__arm64_sys_openat2
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $addr = (uint64)$regs->regs[1];
  $how = (uint64)$regs->regs[2];
  $flags = (uint64)0;
  if ($how != 0) {
    $flags = *(uint64 *)uptr($how);
  }
%s
}`, cgroupPath, body))
		}
		return strings.Join(sections, "\n\n")
	default:
		return fmt.Sprintf(`tracepoint:syscalls:sys_enter_openat
/cgroup == cgroupid(%q)/
{
  $addr = (uint64)args.filename;
  $flags = (uint64)(uint32)args.flags;
%s
}`, cgroupPath, buildBody("uptr"))
	}
}

func leUint32(s string) uint32 {
	if len(s) != 4 {
		panic(fmt.Sprintf("leUint32 requires 4 bytes, got %q", s))
	}
	return binary.LittleEndian.Uint32([]byte(s))
}

func bpfPrefixMatch(addrExpr string, ptrFn string, prefix string) string {
	b := []byte(prefix)
	var checks []string
	offset := 0
	for offset < len(b) {
		rem := len(b) - offset
		addrAt := addrExpr
		if offset > 0 {
			addrAt = fmt.Sprintf("%s + %d", addrExpr, offset)
		}
		switch {
		case rem >= 8:
			v := binary.LittleEndian.Uint64(b[offset : offset+8])
			checks = append(checks, fmt.Sprintf("*(uint64 *)%s(%s) == 0x%x", ptrFn, addrAt, v))
			offset += 8
		case rem >= 4:
			v := binary.LittleEndian.Uint32(b[offset : offset+4])
			checks = append(checks, fmt.Sprintf("*(uint32 *)%s(%s) == 0x%x", ptrFn, addrAt, v))
			offset += 4
		case rem >= 2:
			v := binary.LittleEndian.Uint16(b[offset : offset+2])
			checks = append(checks, fmt.Sprintf("*(uint16 *)%s(%s) == 0x%x", ptrFn, addrAt, v))
			offset += 2
		default:
			v := b[offset]
			checks = append(checks, fmt.Sprintf("*(uint8 *)%s(%s) == 0x%x", ptrFn, addrAt, v))
			offset++
		}
	}
	if len(checks) == 1 {
		return checks[0]
	}
	return "(" + strings.Join(checks, " && ") + ")"
}

func randomTokenHex(byteLen int) string {
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}

func isInterruptExit(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}

	waitStatus, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		return false
	}

	return waitStatus.Signaled() && waitStatus.Signal() == syscall.SIGINT
}

type limitedSyncBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func newLimitedSyncBuffer(limit int) *limitedSyncBuffer {
	return &limitedSyncBuffer{limit: limit}
}

func (b *limitedSyncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.limit <= 0 {
		return len(data), nil
	}

	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(data) > remaining {
			_, _ = b.buf.Write(data[:remaining])
		} else {
			_, _ = b.buf.Write(data)
		}
	}

	return len(data), nil
}

func (b *limitedSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}
