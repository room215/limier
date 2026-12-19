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
	"sort"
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
	bpftraceArgvMarkerPrefix  = "LIMIER_ARG"
	bpftraceEndMarkerPrefix   = "LIMIER_END"
	bpftraceSyncMarkerPrefix  = "LIMIER_SYNC"
	bpftraceStartTimeout      = 10 * time.Second
	bpftraceProbeCheckTimeout = 10 * time.Second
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

type secOpenProbeMode string

const (
	secOpenNone       secOpenProbeMode = ""
	secOpenDpath      secOpenProbeMode = "dpath"
	secOpenDentryHint secOpenProbeMode = "dentry-hint"
)

type probeConfig struct {
	execMode                 execProbeMode
	hasTCPv4                 bool
	hasTCPv6                 bool
	hasInetDgramConn         bool
	hasUDPConn4              bool
	hasUDPConn6              bool
	hasUDPSend4              bool
	hasUDPSend6              bool
	fileMode                 fileProbeMode
	hasOpenKprobe            bool
	hasOpenat2Kprobe         bool
	hasTaskFSPwd             bool
	secOpenMode              secOpenProbeMode
	securityFileOpenPathExpr string
	maxStrLen                string
}

func (p probeConfig) effectiveSecOpenMode() secOpenProbeMode {
	if p.secOpenMode != secOpenNone {
		return p.secOpenMode
	}
	if p.securityFileOpenPathExpr != "" {
		return secOpenDpath
	}
	return secOpenNone
}

func (p probeConfig) effectiveMaxStrLen() string {
	if strings.TrimSpace(p.maxStrLen) != "" {
		return p.maxStrLen
	}
	return bpftracePortableMaxStringSize
}

func (p probeConfig) summary() string {
	secOpen := string(p.effectiveSecOpenMode())
	if secOpen == "" {
		secOpen = "none"
	}
	return fmt.Sprintf(
		"exec=%s tcp4=%t tcp6=%t dgramconn=%t udpconn4=%t udpconn6=%t udpsend4=%t udpsend6=%t file=%s open=%t openat2=%t taskpwd=%t secopen=%s strlen=%s",
		p.execMode, p.hasTCPv4, p.hasTCPv6, p.hasInetDgramConn, p.hasUDPConn4, p.hasUDPConn6, p.hasUDPSend4, p.hasUDPSend6, p.fileMode, p.hasOpenKprobe, p.hasOpenat2Kprobe, p.hasTaskFSPwd, secOpen, p.effectiveMaxStrLen(),
	)
}

type execAttemptKey struct {
	pid  uint64
	task uint64
	seq  uint64
}

type pendingExec struct {
	key        execAttemptKey
	nsecs      int64
	executable string
	rawArgv    string
	timestamp  time.Time
	confirmed  bool
	ended      bool
	dropped    bool
}

type fileSeqKey struct {
	task uint64
	seq  uint64
}

type pendingFileEvent struct {
	key   fileSeqKey
	nsecs int64
	event Event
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
	argvMarker  string
	endMarker   string
	cmd         *exec.Cmd
	stderr      *limitedSyncBuffer
	waitDone    chan struct{}
	stdoutDone  chan struct{}
	readyCh     chan struct{}

	mu                    sync.Mutex
	readyOnce             sync.Once
	readyWall             time.Time
	readyNsecs            int64
	hasReadyTS            bool
	capturing             bool
	stepShellStarted      bool
	activeStep            string
	stepEvents            []Event
	legacyExecIndices     map[int]struct{}
	pendingExecByKey      map[execAttemptKey]*pendingExec
	pendingExecKeysByPid  map[uint64][]execAttemptKey
	earlyExecOKByKey      map[execAttemptKey]int64
	earlyExecFailByKey    map[execAttemptKey]struct{}
	lastPendingExecKey    execAttemptKey
	hasLastPendingExec    bool
	lastAppendedExecEvent bool
	pendingFileByTask     map[uint64]*pendingFileEvent
	resolvedFileKeys      map[fileSeqKey]struct{}
	unmatchedLines        []string
	syncToken             string
	syncCh                chan struct{}
	stepSynced            bool
	stdoutErr             error
	waitErr               error
	closed                bool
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
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start bpftrace session: %w", err)
	}

	nonce := randomTokenHex(8)
	readyMarker := bpftraceReadyMarkerPrefix + "_" + nonce
	eventMarker := bpftraceEventMarkerPrefix + "_" + nonce
	fieldMarker := bpftraceFieldMarkerPrefix + "_" + nonce
	argvMarker := bpftraceArgvMarkerPrefix + "_" + nonce
	endMarker := bpftraceEndMarkerPrefix + "_" + nonce
	eventPrefix := eventMarker + "\t"
	probes := detectProbeConfig(ctx, binary)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("detect bpftrace probes: %w", err)
	}
	normWorkdir := NormalizeWorkdir(workdir)

	scriptFile, err := os.CreateTemp("", "limier-bpftrace-*.bt")
	if err != nil {
		return nil, fmt.Errorf("create bpftrace script: %w", err)
	}

	scriptPath := scriptFile.Name()
	if _, err := scriptFile.WriteString(buildBpftraceScript(cgroupPath, normWorkdir, readyMarker, eventMarker, fieldMarker, argvMarker, endMarker, probes)); err != nil {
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
	cmd.Env = append(os.Environ(), "BPFTRACE_MAX_STRLEN="+probes.effectiveMaxStrLen())
	cmd.Stdout = stdoutWriter

	session := &bpftraceSession{
		cgroupPath:  cgroupPath,
		workdir:     normWorkdir,
		scriptPath:  scriptPath,
		probes:      probes,
		readyMarker: readyMarker,
		eventPrefix: eventPrefix,
		fieldMarker: fieldMarker,
		argvMarker:  argvMarker,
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
	s.legacyExecIndices = map[int]struct{}{}
	s.pendingExecByKey = map[execAttemptKey]*pendingExec{}
	s.pendingExecKeysByPid = map[uint64][]execAttemptKey{}
	s.earlyExecOKByKey = map[execAttemptKey]int64{}
	s.earlyExecFailByKey = map[execAttemptKey]struct{}{}
	s.lastPendingExecKey = execAttemptKey{}
	s.hasLastPendingExec = false
	s.lastAppendedExecEvent = false
	s.pendingFileByTask = map[uint64]*pendingFileEvent{}
	s.resolvedFileKeys = map[fileSeqKey]struct{}{}
	s.syncToken = ""
	s.syncCh = nil
	s.stepSynced = false
	s.stdoutErr = nil
}

func (s *bpftraceSession) finishStep() ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.flushConfirmedPendingExecsLocked()
	s.flushPendingFilesLocked()

	s.capturing = false
	s.syncToken = ""
	s.syncCh = nil
	s.stepSynced = false
	s.pendingExecByKey = nil
	s.pendingExecKeysByPid = nil
	s.earlyExecOKByKey = nil
	s.earlyExecFailByKey = nil
	s.lastPendingExecKey = execAttemptKey{}
	s.hasLastPendingExec = false
	s.lastAppendedExecEvent = false
	s.pendingFileByTask = nil
	s.resolvedFileKeys = nil

	events := make([]Event, len(s.stepEvents))
	copy(events, s.stepEvents)
	for idx := range s.legacyExecIndices {
		if idx >= 0 && idx < len(events) && events[idx].Kind == EventKindProcessExec {
			events[idx].Command = strings.TrimRight(events[idx].Command, "\r\n")
			if len(events[idx].Argv) > 0 {
				events[idx].Argv[len(events[idx].Argv)-1] = strings.TrimRight(events[idx].Argv[len(events[idx].Argv)-1], "\r\n")
			}
		}
	}
	s.legacyExecIndices = nil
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
		s.flushConfirmedPendingExecsLocked()
		s.flushPendingFilesLocked()
		s.capturing = false
		s.hasLastPendingExec = false
		s.lastAppendedExecEvent = false
		s.mu.Unlock()
	case strings.HasPrefix(line, s.eventPrefix):
		// Splitting on the per-session random eventPrefix safely separates multi-CPU interleaved
		// printf records without allowing untrusted argv content to forge event boundaries.
		segments := strings.Split(strings.TrimPrefix(line, s.eventPrefix), s.eventPrefix)
		for _, segment := range segments {
			if segment == "" {
				continue
			}

			s.handleEventSegment(segment)
		}
	default:
		// Multi-line argv values from join(..., argvMarker) appear as continuation lines without a prefix.
		s.mu.Lock()
		if s.capturing && s.hasLastPendingExec {
			if pending := s.pendingExecByKey[s.lastPendingExecKey]; pending != nil && !pending.dropped && len(pending.rawArgv) < bpftraceCommandLimit {
				addition := "\n" + line
				remaining := bpftraceCommandLimit - len(pending.rawArgv)
				if len(addition) > remaining {
					addition = addition[:remaining]
				}
				pending.rawArgv += addition
			}
		} else if s.capturing && s.lastAppendedExecEvent && len(s.stepEvents) > 0 && s.stepEvents[len(s.stepEvents)-1].Kind == EventKindProcessExec {
			last := &s.stepEvents[len(s.stepEvents)-1]
			if len(last.Command) < bpftraceCommandLimit {
				addition := "\n" + line
				remaining := bpftraceCommandLimit - len(last.Command)
				if len(addition) > remaining {
					addition = addition[:remaining]
				}
				last.Command += addition
				if len(last.Argv) > 0 {
					last.Argv[len(last.Argv)-1] += addition
				}
			}
		} else if strings.TrimSpace(line) != "" && len(s.unmatchedLines) < bpftraceUnmatchedLimit {
			s.unmatchedLines = append(s.unmatchedLines, line)
		}
		s.mu.Unlock()
	}
}

func (s *bpftraceSession) handleEventSegment(segment string) {
	recordType, rest, ok := strings.Cut(segment, "\t")
	if !ok {
		s.recordStdoutErr(fmt.Errorf("parse bpftrace event %q: missing event type separator", segment))
		return
	}

	s.mu.Lock()
	hasReadyTS := s.hasReadyTS
	readyWall := s.readyWall
	readyNsecs := s.readyNsecs
	s.mu.Unlock()

	switch recordType {
	case "exec_enter":
		pending, err := parseBpftraceExecEnter(rest, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.recordPendingExecLocked(pending)
		}
		s.mu.Unlock()
	case "exec_end":
		key, err := parseBpftraceExecEnd(rest)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.endPendingExecLocked(key)
		}
		s.mu.Unlock()
	case "exec_ok":
		nsecs, key, err := parseBpftraceExecStatus(rest)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.lastAppendedExecEvent = false
			s.confirmPendingExecLocked(key, nsecs)
		}
		s.mu.Unlock()
	case "exec_fail":
		_, key, err := parseBpftraceExecStatus(rest)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.lastAppendedExecEvent = false
			s.dropPendingExecLocked(key)
		}
		s.mu.Unlock()
	case "exec":
		event, keep, err := parseBpftraceExecEvent(rest, s.argvMarker, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		if !keep {
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.hasLastPendingExec = false
			committed := s.commitExecEventLocked(event)
			s.lastAppendedExecEvent = committed
			if committed {
				if s.legacyExecIndices == nil {
					s.legacyExecIndices = map[int]struct{}{}
				}
				s.legacyExecIndices[len(s.stepEvents)-1] = struct{}{}
			}
		}
		s.mu.Unlock()
	case "net":
		s.mu.Lock()
		if s.capturing {
			s.hasLastPendingExec = false
			s.lastAppendedExecEvent = false
		}
		s.mu.Unlock()
		event, keep, err := parseBpftraceNetEvent(rest, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		if !keep {
			return
		}
		s.mu.Lock()
		if s.capturing {
			event.Step = s.activeStep
			s.stepEvents = append(s.stepEvents, event)
		}
		s.mu.Unlock()
	case "file":
		s.mu.Lock()
		if s.capturing {
			s.hasLastPendingExec = false
			s.lastAppendedExecEvent = false
		}
		s.mu.Unlock()
		event, keep, err := parseBpftraceFileEvent(rest, s.workdir, s.fieldMarker, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		if !keep {
			return
		}
		s.mu.Lock()
		if s.capturing {
			if s.shouldSuppressRuncFileLocked(event) {
				s.mu.Unlock()
				return
			}
			event.Step = s.activeStep
			s.stepEvents = append(s.stepEvents, event)
		}
		s.mu.Unlock()
	case "file_raw":
		s.mu.Lock()
		if s.capturing {
			s.hasLastPendingExec = false
			s.lastAppendedExecEvent = false
		}
		s.mu.Unlock()
		nsecs, key, event, keep, err := parseBpftraceCorrelatedFileEvent(rest, s.workdir, s.fieldMarker, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		if !keep {
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.recordPendingFileRawLocked(nsecs, key, event)
		}
		s.mu.Unlock()
	case "file_resolved":
		s.mu.Lock()
		if s.capturing {
			s.hasLastPendingExec = false
			s.lastAppendedExecEvent = false
		}
		s.mu.Unlock()
		_, key, event, keep, err := parseBpftraceCorrelatedFileEvent(rest, s.workdir, s.fieldMarker, hasReadyTS, readyWall, readyNsecs)
		if err != nil {
			s.recordStdoutErr(err)
			return
		}
		s.mu.Lock()
		if s.capturing {
			s.recordResolvedFileLocked(key, event, keep)
		}
		s.mu.Unlock()
	default:
		s.recordStdoutErr(fmt.Errorf("parse bpftrace event %q: unknown record type %q", segment, recordType))
	}
}

func (s *bpftraceSession) recordStdoutErr(err error) {
	s.mu.Lock()
	if s.capturing && s.stdoutErr == nil {
		s.stdoutErr = err
	}
	s.mu.Unlock()
}

func (s *bpftraceSession) ensurePendingMapsLocked() {
	if s.pendingExecByKey == nil {
		s.pendingExecByKey = map[execAttemptKey]*pendingExec{}
	}
	if s.pendingExecKeysByPid == nil {
		s.pendingExecKeysByPid = map[uint64][]execAttemptKey{}
	}
	if s.earlyExecOKByKey == nil {
		s.earlyExecOKByKey = map[execAttemptKey]int64{}
	}
	if s.earlyExecFailByKey == nil {
		s.earlyExecFailByKey = map[execAttemptKey]struct{}{}
	}
	if s.pendingFileByTask == nil {
		s.pendingFileByTask = map[uint64]*pendingFileEvent{}
	}
	if s.resolvedFileKeys == nil {
		s.resolvedFileKeys = map[fileSeqKey]struct{}{}
	}
}

func (s *bpftraceSession) recordPendingExecLocked(pending *pendingExec) {
	s.ensurePendingMapsLocked()

	key := pending.key
	if _, failed := s.earlyExecFailByKey[key]; failed {
		delete(s.earlyExecFailByKey, key)
		pending.dropped = true
	} else if _, ok := s.earlyExecOKByKey[key]; ok {
		delete(s.earlyExecOKByKey, key)
		pending.confirmed = true
	}

	if pending.confirmed && !pending.dropped && s.syncToken != "" && strings.Contains(pending.rawArgv, s.syncToken) {
		s.clearPendingForPidLocked(key.pid)
		event := buildExecEvent(pending.executable, pending.rawArgv, s.argvMarker, pending.timestamp, false)
		s.commitExecEventLocked(event)
		s.hasLastPendingExec = false
		s.lastAppendedExecEvent = false
		return
	}

	s.pendingExecByKey[key] = pending
	keys := s.pendingExecKeysByPid[key.pid]
	found := false
	for _, existing := range keys {
		if existing == key {
			found = true
			break
		}
	}
	if !found {
		s.pendingExecKeysByPid[key.pid] = append(keys, key)
	}
	s.lastPendingExecKey = key
	s.hasLastPendingExec = true
	s.lastAppendedExecEvent = false
}

func (s *bpftraceSession) endPendingExecLocked(key execAttemptKey) {
	if s.hasLastPendingExec && s.lastPendingExecKey == key {
		s.hasLastPendingExec = false
	}
	pending := s.pendingExecByKey[key]
	if pending == nil {
		return
	}
	if pending.dropped {
		s.removePendingExecKeyLocked(key)
		return
	}
	pending.ended = true
	if pending.confirmed {
		s.clearPendingForPidLocked(key.pid)
		event := buildExecEvent(pending.executable, pending.rawArgv, s.argvMarker, pending.timestamp, false)
		s.commitExecEventLocked(event)
	}
}

func (s *bpftraceSession) confirmPendingExecLocked(key execAttemptKey, nsecs int64) {
	s.ensurePendingMapsLocked()

	pending := s.pendingExecByKey[key]
	if pending == nil {
		s.earlyExecOKByKey[key] = nsecs
		return
	}
	if pending.dropped {
		s.removePendingExecKeyLocked(key)
		return
	}
	pending.confirmed = true

	if pending.ended || (s.syncToken != "" && strings.Contains(pending.rawArgv, s.syncToken)) {
		if s.hasLastPendingExec && s.lastPendingExecKey == key {
			s.hasLastPendingExec = false
		}
		// Successful execve replaces the entire process image and terminates sibling threads.
		s.clearPendingForPidLocked(key.pid)
		event := buildExecEvent(pending.executable, pending.rawArgv, s.argvMarker, pending.timestamp, false)
		s.commitExecEventLocked(event)
	}
}

func (s *bpftraceSession) dropPendingExecLocked(key execAttemptKey) {
	s.ensurePendingMapsLocked()

	pending := s.pendingExecByKey[key]
	if pending == nil {
		s.earlyExecFailByKey[key] = struct{}{}
		return
	}
	if !pending.ended && s.hasLastPendingExec && s.lastPendingExecKey == key {
		pending.dropped = true
		return
	}
	s.removePendingExecKeyLocked(key)
}

func (s *bpftraceSession) removePendingExecKeyLocked(key execAttemptKey) {
	if s.pendingExecByKey == nil {
		return
	}
	delete(s.pendingExecByKey, key)
	keys := s.pendingExecKeysByPid[key.pid]
	if len(keys) == 0 {
		return
	}
	filtered := keys[:0]
	for _, existing := range keys {
		if existing != key {
			filtered = append(filtered, existing)
		}
	}
	if len(filtered) == 0 {
		delete(s.pendingExecKeysByPid, key.pid)
	} else {
		s.pendingExecKeysByPid[key.pid] = filtered
	}
}

func (s *bpftraceSession) clearPendingForPidLocked(pid uint64) {
	for _, key := range s.pendingExecKeysByPid[pid] {
		delete(s.pendingExecByKey, key)
	}
	delete(s.pendingExecKeysByPid, pid)
}

func (s *bpftraceSession) flushConfirmedPendingExecsLocked() {
	if len(s.pendingExecByKey) == 0 {
		return
	}
	var confirmed []*pendingExec
	for _, pending := range s.pendingExecByKey {
		if pending.confirmed && !pending.dropped {
			confirmed = append(confirmed, pending)
		}
	}
	if len(confirmed) == 0 {
		return
	}
	sort.Slice(confirmed, func(i int, j int) bool {
		if confirmed[i].nsecs != confirmed[j].nsecs {
			return confirmed[i].nsecs < confirmed[j].nsecs
		}
		if confirmed[i].key.pid != confirmed[j].key.pid {
			return confirmed[i].key.pid < confirmed[j].key.pid
		}
		return confirmed[i].key.seq < confirmed[j].key.seq
	})
	for _, pending := range confirmed {
		if _, stillPresent := s.pendingExecByKey[pending.key]; !stillPresent {
			continue
		}
		s.clearPendingForPidLocked(pending.key.pid)
		event := buildExecEvent(pending.executable, pending.rawArgv, s.argvMarker, pending.timestamp, false)
		s.commitExecEventLocked(event)
	}
}

func (s *bpftraceSession) shouldSuppressRuncFileLocked(event Event) bool {
	// Suppress runc's own UID lookup of /etc/passwd during container exec bootstrap
	// or sync-barrier teardown so it cannot mask a package reading /etc/passwd inside the step.
	return event.Path == "/etc/passwd" &&
		event.Access == FileAccessRead &&
		event.Process == "runc:[2:INIT]" &&
		(!s.stepShellStarted || s.syncToken != "")
}

func (s *bpftraceSession) recordPendingFileRawLocked(nsecs int64, key fileSeqKey, event Event) {
	s.ensurePendingMapsLocked()
	if s.shouldSuppressRuncFileLocked(event) {
		return
	}
	event.Step = s.activeStep
	if key.seq == 0 {
		s.stepEvents = append(s.stepEvents, event)
		return
	}
	if _, alreadyResolved := s.resolvedFileKeys[key]; alreadyResolved {
		delete(s.resolvedFileKeys, key)
		return
	}
	if prev := s.pendingFileByTask[key.task]; prev != nil && prev.key != key {
		s.stepEvents = append(s.stepEvents, prev.event)
	}
	s.pendingFileByTask[key.task] = &pendingFileEvent{
		key:   key,
		nsecs: nsecs,
		event: event,
	}
}

func (s *bpftraceSession) recordResolvedFileLocked(key fileSeqKey, event Event, keep bool) {
	s.ensurePendingMapsLocked()
	if key.seq != 0 {
		matchedPending := false
		if prev := s.pendingFileByTask[key.task]; prev != nil {
			if prev.key == key {
				delete(s.pendingFileByTask, key.task)
				matchedPending = true
			} else if prev.key.seq < key.seq {
				s.stepEvents = append(s.stepEvents, prev.event)
				delete(s.pendingFileByTask, key.task)
			}
		}
		if !matchedPending {
			if len(s.resolvedFileKeys) >= 8192 {
				clear(s.resolvedFileKeys)
			}
			s.resolvedFileKeys[key] = struct{}{}
		}
	}
	if !keep {
		return
	}
	if s.shouldSuppressRuncFileLocked(event) {
		return
	}
	event.Step = s.activeStep
	s.stepEvents = append(s.stepEvents, event)
}

func (s *bpftraceSession) flushPendingFilesLocked() {
	if len(s.pendingFileByTask) == 0 {
		return
	}
	pending := make([]*pendingFileEvent, 0, len(s.pendingFileByTask))
	for _, item := range s.pendingFileByTask {
		pending = append(pending, item)
	}
	sort.Slice(pending, func(i int, j int) bool {
		if pending[i].nsecs != pending[j].nsecs {
			return pending[i].nsecs < pending[j].nsecs
		}
		if pending[i].key.task != pending[j].key.task {
			return pending[i].key.task < pending[j].key.task
		}
		return pending[i].key.seq < pending[j].key.seq
	})
	for _, item := range pending {
		s.stepEvents = append(s.stepEvents, item.event)
	}
	s.pendingFileByTask = map[uint64]*pendingFileEvent{}
	s.resolvedFileKeys = map[fileSeqKey]struct{}{}
}

func (s *bpftraceSession) commitExecEventLocked(event Event) bool {
	if s.syncToken != "" && strings.Contains(event.Command, s.syncToken) {
		s.stepSynced = true
		if s.syncCh != nil {
			close(s.syncCh)
			s.syncCh = nil
		}
		return false
	}
	if !isRuncInitExec(event) {
		s.stepShellStarted = true
	}
	event.Step = s.activeStep
	s.stepEvents = append(s.stepEvents, event)
	return true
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

func parseBpftraceExecEnter(rest string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (*pendingExec, error) {
	// Format: <nsecs>\t<pid>\t<task>\t<seq>\t<executable>\t<joinedArgv>
	parts := strings.SplitN(rest, "\t", 6)
	if len(parts) < 5 {
		return nil, fmt.Errorf("parse bpftrace exec_enter event %q: expected timestamp, pid, task, seq, and executable", rest)
	}

	nsecs, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse bpftrace timestamp %q: %w", parts[0], err)
	}
	timestamp := resolveTimestampFromNsecs(nsecs, hasReadyTS, readyWall, readyNsecs)

	pid, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse bpftrace exec_enter pid %q: %w", parts[1], err)
	}
	task, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse bpftrace exec_enter task %q: %w", parts[2], err)
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse bpftrace exec_enter seq %q: %w", parts[3], err)
	}

	rawArgv := ""
	if len(parts) == 6 {
		rawArgv = parts[5]
	}

	return &pendingExec{
		key:        execAttemptKey{pid: pid, task: task, seq: seq},
		nsecs:      nsecs,
		executable: strings.TrimSpace(parts[4]),
		rawArgv:    rawArgv,
		timestamp:  timestamp,
	}, nil
}

func parseBpftraceExecEnd(rest string) (execAttemptKey, error) {
	// Format: <pid>\t<task>\t<seq>
	parts := strings.SplitN(rest, "\t", 3)
	if len(parts) < 3 {
		return execAttemptKey{}, fmt.Errorf("parse bpftrace exec_end %q: expected pid, task, and seq", rest)
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return execAttemptKey{}, fmt.Errorf("parse bpftrace exec_end pid %q: %w", parts[0], err)
	}
	task, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return execAttemptKey{}, fmt.Errorf("parse bpftrace exec_end task %q: %w", parts[1], err)
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
	if err != nil {
		return execAttemptKey{}, fmt.Errorf("parse bpftrace exec_end seq %q: %w", parts[2], err)
	}
	return execAttemptKey{pid: pid, task: task, seq: seq}, nil
}

func parseBpftraceExecStatus(rest string) (int64, execAttemptKey, error) {
	// Format: <nsecs>\t<pid>\t<task>\t<seq>
	parts := strings.SplitN(rest, "\t", 4)
	if len(parts) < 4 {
		return 0, execAttemptKey{}, fmt.Errorf("parse bpftrace exec status %q: expected timestamp, pid, task, and seq", rest)
	}

	nsecs, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return 0, execAttemptKey{}, fmt.Errorf("parse bpftrace exec status timestamp %q: %w", parts[0], err)
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, execAttemptKey{}, fmt.Errorf("parse bpftrace exec status pid %q: %w", parts[1], err)
	}
	task, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
	if err != nil {
		return 0, execAttemptKey{}, fmt.Errorf("parse bpftrace exec status task %q: %w", parts[2], err)
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
	if err != nil {
		return 0, execAttemptKey{}, fmt.Errorf("parse bpftrace exec status seq %q: %w", parts[3], err)
	}
	return nsecs, execAttemptKey{pid: pid, task: task, seq: seq}, nil
}

func resolveTimestampFromNsecs(nsecs int64, hasReadyTS bool, readyWall time.Time, readyNsecs int64) time.Time {
	if hasReadyTS {
		return readyWall.Add(time.Duration(nsecs - readyNsecs)).UTC()
	}
	return time.Now().UTC()
}

func resolveEventTimestamp(rawNsecs string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (time.Time, error) {
	nsecs, err := strconv.ParseInt(strings.TrimSpace(rawNsecs), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse bpftrace timestamp %q: %w", rawNsecs, err)
	}
	return resolveTimestampFromNsecs(nsecs, hasReadyTS, readyWall, readyNsecs), nil
}

func splitExecArgv(rawArgv string, argvMarker string, trimTrailingNewlines bool) []string {
	value := rawArgv
	if trimTrailingNewlines {
		value = strings.TrimRight(value, "\r\n")
	}
	if value == "" || argvMarker == "" {
		return nil
	}
	return strings.Split(value, argvMarker)
}

func buildExecEvent(executable string, rawArgv string, argvMarker string, timestamp time.Time, trimTrailingNewlines bool) Event {
	argv := splitExecArgv(rawArgv, argvMarker, trimTrailingNewlines)
	joined := rawArgv
	if trimTrailingNewlines {
		joined = strings.TrimSpace(strings.TrimRight(rawArgv, "\r\n"))
	}
	if len(argv) > 0 {
		joined = strings.Join(argv, " ")
	}
	return Event{
		Kind:       EventKindProcessExec,
		Executable: executable,
		Argv:       argv,
		Command:    formatExecCommand(executable, joined),
		Timestamp:  timestamp,
	}
}

func parseBpftraceExecEvent(rest string, argvMarker string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	parts := strings.SplitN(rest, "\t", 3)
	if len(parts) < 2 {
		return Event{}, false, fmt.Errorf("parse bpftrace exec event %q: expected timestamp and command", rest)
	}

	timestamp, err := resolveEventTimestamp(parts[0], hasReadyTS, readyWall, readyNsecs)
	if err != nil {
		return Event{}, false, err
	}

	var executable string
	var rawArgv string
	if len(parts) == 3 {
		executable = strings.TrimSpace(parts[1])
		rawArgv = parts[2]
	} else {
		rawArgv = parts[1]
	}

	effectiveMarker := argvMarker
	if effectiveMarker != "" && !strings.Contains(rawArgv, effectiveMarker) {
		effectiveMarker = ""
	}
	return buildExecEvent(executable, rawArgv, effectiveMarker, timestamp, true), true, nil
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

func parseBpftraceCorrelatedFileEvent(rest string, workdir string, fieldMarker string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (int64, fileSeqKey, Event, bool, error) {
	// Format: <nsecs>\t<task>\t<fseq>\t<flags>\t<dirHint>\t<comm>\t<fieldMarker>\t<path>
	parts := strings.SplitN(rest, "\t", 4)
	if len(parts) < 4 {
		return 0, fileSeqKey{}, Event{}, false, fmt.Errorf("parse bpftrace correlated file event %q: expected timestamp, task, seq, and payload", rest)
	}
	nsecs, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return 0, fileSeqKey{}, Event{}, false, fmt.Errorf("parse bpftrace file timestamp %q: %w", parts[0], err)
	}
	task, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, fileSeqKey{}, Event{}, false, fmt.Errorf("parse bpftrace file task %q: %w", parts[1], err)
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
	if err != nil {
		return 0, fileSeqKey{}, Event{}, false, fmt.Errorf("parse bpftrace file seq %q: %w", parts[2], err)
	}
	event, keep, err := parseBpftraceFileEvent(parts[0]+"\t"+parts[3], workdir, fieldMarker, hasReadyTS, readyWall, readyNsecs)
	if err != nil {
		return 0, fileSeqKey{}, Event{}, false, err
	}
	return nsecs, fileSeqKey{task: task, seq: seq}, event, keep, nil
}

func parseBpftraceFileEvent(rest string, workdir string, fieldMarker string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, bool, error) {
	// Format: <nsecs>\t<flags>\t[<dirHint>\t]<comm>\t<fieldMarker>\t<path>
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

	dirHint := FileDirHintNone
	payload := parts[2]
	if hintPart, afterHint, ok := strings.Cut(payload, "\t"); ok {
		if hintVal, parseErr := strconv.ParseUint(strings.TrimSpace(hintPart), 10, 64); parseErr == nil {
			if fieldMarker == "" || strings.Contains(afterHint, "\t"+fieldMarker+"\t") {
				dirHint = FileDirHint(hintVal)
				payload = afterHint
			}
		}
	}

	var rawComm string
	var rawPath string
	if fieldMarker != "" {
		sep := "\t" + fieldMarker + "\t"
		commPart, pathPart, ok := strings.Cut(payload, sep)
		if !ok {
			return Event{}, false, fmt.Errorf("parse bpftrace file event %q: missing field separator", rest)
		}
		rawComm = commPart
		rawPath = pathPart
	} else {
		commPart, pathPart, ok := strings.Cut(payload, "\t")
		if !ok {
			return Event{}, false, fmt.Errorf("parse bpftrace file event %q: missing path field", rest)
		}
		rawComm = commPart
		rawPath = pathPart
	}

	resolvedPath := ResolveFileDirHint(rawPath, dirHint)
	cleanPath, access, scope, keep := ClassifyFileAccess(resolvedPath, flags, workdir)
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

type probeCapsCacheKey struct {
	binary                 string
	baseCfg                probeConfig
	hasSecurityFileOpenSym bool
}

var (
	probeCapsMu    sync.Mutex
	probeCapsCache = map[probeCapsCacheKey]cachedBpftraceCaps{}
)

type cachedBpftraceCaps struct {
	hasTaskFSPwd             bool
	secOpenMode              secOpenProbeMode
	securityFileOpenPathExpr string
	maxStrLen                string
}

func detectProbeConfig(ctx context.Context, binary string) probeConfig {
	cfg := probeConfig{
		execMode:  execProbeTracepoint,
		fileMode:  fileProbeTracepoint,
		maxStrLen: bpftracePortableMaxStringSize,
	}

	if ctx.Err() != nil {
		return cfg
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

	if strings.TrimSpace(binary) != "" && ctx.Err() == nil {
		caps := detectBpftraceCapabilities(ctx, binary, cfg, kernelHasSymbols("security_file_open"))
		cfg.hasTaskFSPwd = caps.hasTaskFSPwd
		cfg.secOpenMode = caps.secOpenMode
		cfg.securityFileOpenPathExpr = caps.securityFileOpenPathExpr
		if caps.maxStrLen != "" {
			cfg.maxStrLen = caps.maxStrLen
		}
	}

	return cfg
}

func detectBpftraceCapabilities(ctx context.Context, binary string, baseCfg probeConfig, hasSecurityFileOpenSym bool) cachedBpftraceCaps {
	if ctx.Err() != nil {
		return cachedBpftraceCaps{}
	}

	baseKeyCfg := baseCfg
	baseKeyCfg.hasTaskFSPwd = false
	baseKeyCfg.secOpenMode = secOpenNone
	baseKeyCfg.securityFileOpenPathExpr = ""
	baseKeyCfg.maxStrLen = ""

	cacheKey := probeCapsCacheKey{
		binary:                 binary,
		baseCfg:                baseKeyCfg,
		hasSecurityFileOpenSym: hasSecurityFileOpenSym,
	}

	probeCapsMu.Lock()
	if cached, ok := probeCapsCache[cacheKey]; ok {
		probeCapsMu.Unlock()
		return cached
	}
	probeCapsMu.Unlock()

	type secOpenOption struct {
		mode     secOpenProbeMode
		pathExpr string
	}
	var secOptions []secOpenOption
	if hasSecurityFileOpenSym && ctx.Err() == nil {
		if bpftraceSupportsKfuncDpath(ctx, binary) {
			secOptions = append(secOptions,
				secOpenOption{mode: secOpenDpath, pathExpr: "path(args.file->f_path)"},
				secOpenOption{mode: secOpenDpath, pathExpr: "path(&args.file->f_path)"},
			)
		}
		secOptions = append(secOptions, secOpenOption{mode: secOpenDentryHint})
	}

	type probeCandidate struct {
		hasTaskFSPwd bool
		sec          secOpenOption
	}
	var candidates []probeCandidate
	canTaskFSPwd := baseKeyCfg.fileMode != fileProbeTracepoint
	if canTaskFSPwd {
		for _, sec := range secOptions {
			candidates = append(candidates, probeCandidate{hasTaskFSPwd: true, sec: sec})
		}
	}
	for _, sec := range secOptions {
		candidates = append(candidates, probeCandidate{hasTaskFSPwd: false, sec: sec})
	}
	if canTaskFSPwd {
		candidates = append(candidates, probeCandidate{hasTaskFSPwd: true})
	}
	candidates = append(candidates, probeCandidate{hasTaskFSPwd: false})

	strLenCandidates := []string{"200", "160", "128", "96"}
	caps := cachedBpftraceCaps{maxStrLen: bpftracePortableMaxStringSize}

	found := false
	for _, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		probeCfg := baseKeyCfg
		probeCfg.hasTaskFSPwd = cand.hasTaskFSPwd
		probeCfg.secOpenMode = cand.sec.mode
		probeCfg.securityFileOpenPathExpr = cand.sec.pathExpr

		checkScript := buildVerificationScript(probeCfg)
		for _, strLen := range strLenCandidates {
			if ctx.Err() != nil {
				break
			}
			if verifyBpftraceScript(ctx, binary, checkScript, strLen) {
				caps = cachedBpftraceCaps{
					hasTaskFSPwd:             cand.hasTaskFSPwd,
					secOpenMode:              cand.sec.mode,
					securityFileOpenPathExpr: cand.sec.pathExpr,
					maxStrLen:                strLen,
				}
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	if ctx.Err() == nil {
		probeCapsMu.Lock()
		probeCapsCache[cacheKey] = caps
		probeCapsMu.Unlock()
	}
	return caps
}

func buildVerificationScript(probes probeConfig) string {
	script := buildBpftraceScript("/sys/fs/cgroup", "/workspace", "LIMIER_READY_chk", "LIMIER_EVENT_chk", "LIMIER_FIELD_chk", "LIMIER_ARG_chk", "LIMIER_END_chk", probes)
	// Use runtime /cgroup == 0/ instead of constant /0/ so LLVM cannot dead-code-eliminate
	// probe bodies before BPF 512-byte stack verification and kernel verifier checks.
	script = strings.ReplaceAll(script, `/cgroup == cgroupid("/sys/fs/cgroup")/`, `/cgroup == 0/`)
	readyBlock := "interval:ms:50\n/@limier_ready == 0/\n{\n  @limier_ready = 1;\n  printf(\"LIMIER_READY_chk\\t%llu\\n\", nsecs);\n}"
	exitBlock := "interval:ms:1\n{\n  @limier_ready = 1;\n  exit();\n}"
	return strings.Replace(script, readyBlock, exitBlock, 1)
}

func bpftraceSupportsKfuncDpath(ctx context.Context, binary string) bool {
	if ctx.Err() != nil {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, bpftraceProbeCheckTimeout)
	defer cancel()

	out, err := exec.CommandContext(checkCtx, binary, "--info").CombinedOutput()
	if err != nil {
		return false
	}
	return parseBpftraceInfoKfuncDpath(string(out))
}

func parseBpftraceInfoKfuncDpath(infoOutput string) bool {
	hasKfunc := false
	hasDpath := false
	for _, rawLine := range strings.Split(infoOutput, "\n") {
		line := strings.ToLower(strings.TrimSpace(rawLine))
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "kfunc":
			hasKfunc = val == "yes"
		case "dpath":
			hasDpath = val == "yes"
		}
	}
	return hasKfunc && hasDpath
}

func verifyBpftraceScript(ctx context.Context, binary string, script string, maxStrLen string) bool {
	if ctx.Err() != nil {
		return false
	}

	scriptFile, err := os.CreateTemp("", "limier-bpftrace-check-*.bt")
	if err != nil {
		return false
	}
	scriptPath := scriptFile.Name()
	defer os.Remove(scriptPath)

	if _, err := scriptFile.WriteString(script); err != nil {
		_ = scriptFile.Close()
		return false
	}
	if err := scriptFile.Close(); err != nil {
		return false
	}

	checkCtx, cancel := context.WithTimeout(ctx, bpftraceProbeCheckTimeout)
	defer cancel()

	if strings.TrimSpace(maxStrLen) == "" {
		maxStrLen = bpftracePortableMaxStringSize
	}
	cmd := exec.CommandContext(checkCtx, binary, "-q", scriptPath)
	cmd.Env = append(os.Environ(), "BPFTRACE_MAX_STRLEN="+maxStrLen)
	return cmd.Run() == nil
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

func buildBpftraceScript(cgroupPath string, workdir string, readyMarker string, eventMarker string, fieldMarker string, argvMarker string, endMarker string, probes probeConfig) string {
	withFileSeq := probes.effectiveSecOpenMode() != secOpenNone
	execProbes := buildExecProbes(cgroupPath, eventMarker, argvMarker, probes.execMode, withFileSeq)
	netProbes := buildNetworkProbes(cgroupPath, eventMarker, probes)
	fileProbes := buildFileAccessProbes(cgroupPath, workdir, eventMarker, fieldMarker, probes)

	clearFileSeq := ""
	if withFileSeq {
		clearFileSeq = "\n  clear(@file_seq);"
	}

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
  clear(@exec_task_seq);%s
}
`, execProbes, netProbes, fileProbes, readyMarker, endMarker, clearFileSeq)
}

func buildExecProbes(cgroupPath string, eventMarker string, argvMarker string, probeMode execProbeMode, withFileSeq bool) string {
	advanceFileSeq := ""
	if withFileSeq {
		advanceFileSeq = "\n  @file_seq[$task] += 1;"
	}

	switch probeMode {
	case execProbeKprobeAMD64:
		// Prefer syscall-wrapper kprobes over syscalls:sys_enter_execve* tracepoints:
		// Ubuntu 7.0 (e.g. 7.0.0-1020-azure) and Linux 7.1.6+ carry a perf_syscall_enter()
		// regression that restricts faultable syscall-enter tracepoints to CPU 0 only.
		return fmt.Sprintf(`kprobe:__x64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $task = (uint64)curtask;
  @exec_task_seq[$task] += 1;
  $seq = (uint64)@exec_task_seq[$task];%s
  printf("%s\texec_enter\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t", nsecs, pid, $task, $seq, str(uptr($regs->di)));
  join(uptr($regs->si), %q);
  printf("%s\texec_end\t%%llu\t%%llu\t%%llu\n", pid, $task, $seq);
}

kprobe:__x64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $task = (uint64)curtask;
  @exec_task_seq[$task] += 1;
  $seq = (uint64)@exec_task_seq[$task];%s
  printf("%s\texec_enter\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t", nsecs, pid, $task, $seq, str(uptr($regs->si)));
  join(uptr($regs->dx), %q);
  printf("%s\texec_end\t%%llu\t%%llu\t%%llu\n", pid, $task, $seq);
}

kretprobe:__x64_sys_execve,
kretprobe:__x64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $task = (uint64)curtask;
  $seq = (uint64)@exec_task_seq[$task];
  if (retval == 0) {
    printf("%s\texec_ok\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  } else {
    printf("%s\texec_fail\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  }
}`, cgroupPath, advanceFileSeq, eventMarker, argvMarker, eventMarker, cgroupPath, advanceFileSeq, eventMarker, argvMarker, eventMarker, cgroupPath, eventMarker, eventMarker)
	case execProbeKprobeARM64:
		return fmt.Sprintf(`kprobe:__arm64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $task = (uint64)curtask;
  @exec_task_seq[$task] += 1;
  $seq = (uint64)@exec_task_seq[$task];%s
  printf("%s\texec_enter\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t", nsecs, pid, $task, $seq, str(uptr($regs->regs[0])));
  join(uptr($regs->regs[1]), %q);
  printf("%s\texec_end\t%%llu\t%%llu\t%%llu\n", pid, $task, $seq);
}

kprobe:__arm64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $task = (uint64)curtask;
  @exec_task_seq[$task] += 1;
  $seq = (uint64)@exec_task_seq[$task];%s
  printf("%s\texec_enter\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t", nsecs, pid, $task, $seq, str(uptr($regs->regs[1])));
  join(uptr($regs->regs[2]), %q);
  printf("%s\texec_end\t%%llu\t%%llu\t%%llu\n", pid, $task, $seq);
}

kretprobe:__arm64_sys_execve,
kretprobe:__arm64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $task = (uint64)curtask;
  $seq = (uint64)@exec_task_seq[$task];
  if (retval == 0) {
    printf("%s\texec_ok\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  } else {
    printf("%s\texec_fail\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  }
}`, cgroupPath, advanceFileSeq, eventMarker, argvMarker, eventMarker, cgroupPath, advanceFileSeq, eventMarker, argvMarker, eventMarker, cgroupPath, eventMarker, eventMarker)
	default:
		return fmt.Sprintf(`tracepoint:syscalls:sys_enter_execve,
tracepoint:syscalls:sys_enter_execveat
/cgroup == cgroupid(%q)/
{
  $task = (uint64)curtask;
  @exec_task_seq[$task] += 1;
  $seq = (uint64)@exec_task_seq[$task];%s
  printf("%s\texec_enter\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t", nsecs, pid, $task, $seq, str(args.filename));
  join(args.argv, %q);
  printf("%s\texec_end\t%%llu\t%%llu\t%%llu\n", pid, $task, $seq);
}

tracepoint:syscalls:sys_exit_execve,
tracepoint:syscalls:sys_exit_execveat
/cgroup == cgroupid(%q)/
{
  $task = (uint64)curtask;
  $seq = (uint64)@exec_task_seq[$task];
  if (args.ret == 0) {
    printf("%s\texec_ok\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  } else {
    printf("%s\texec_fail\t%%llu\t%%llu\t%%llu\t%%llu\n", nsecs, pid, $task, $seq);
  }
}`, cgroupPath, advanceFileSeq, eventMarker, argvMarker, eventMarker, cgroupPath, eventMarker, eventMarker)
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

func buildDirHintChain(rules []fileDirHintRule, d0Var, d1Var, d2Var, d3Var, n0Var, n1Var, n2Var, rootVar string, indent string, emitOnSensitive bool) string {
	var b strings.Builder
	for i, rule := range rules {
		var cond string
		if rule.IsRoot {
			cond = fmt.Sprintf("%s == %s", d0Var, rootVar)
		} else {
			var parts []string
			if rule.D0 != "" {
				parts = append(parts, n0Var+" != 0", bpfExactCStringMatch(n0Var, "kptr", rule.D0))
			}
			if rule.D1IsRoot {
				parts = append(parts, d1Var+" == "+rootVar)
			}
			if rule.D1 != "" {
				parts = append(parts, n1Var+" != 0", bpfExactCStringMatch(n1Var, "kptr", rule.D1))
			}
			if rule.D2IsRoot {
				parts = append(parts, d2Var+" == "+rootVar)
			}
			if rule.D2 != "" {
				parts = append(parts, n2Var+" != 0", bpfExactCStringMatch(n2Var, "kptr", rule.D2))
			}
			if rule.D3IsRoot {
				parts = append(parts, d3Var+" == "+rootVar)
			}
			cond = strings.Join(parts, " && ")
		}
		if i == 0 {
			fmt.Fprintf(&b, "%sif (%s) {\n", indent, cond)
		} else {
			fmt.Fprintf(&b, "%s} else if (%s) {\n", indent, cond)
		}
		fmt.Fprintf(&b, "%s  $dir_hint = %d;\n", indent, rule.Hint)
		if emitOnSensitive && rule.SensitiveRead {
			fmt.Fprintf(&b, "%s  $emit = 1;\n", indent)
		}
	}
	if len(rules) > 0 {
		fmt.Fprintf(&b, "%s}", indent)
	}
	return b.String()
}

func buildBasenameMatchChain(basenames []string, nameVar string, indent string) string {
	var b strings.Builder
	for i, base := range basenames {
		cond := bpfExactCStringMatch(nameVar, "kptr", base)
		if i == 0 {
			fmt.Fprintf(&b, "%sif (%s) {\n", indent, cond)
		} else {
			fmt.Fprintf(&b, "%s} else if (%s) {\n", indent, cond)
		}
		fmt.Fprintf(&b, "%s  $emit = 1;\n", indent)
	}
	if len(basenames) > 0 {
		fmt.Fprintf(&b, "%s}", indent)
	}
	return b.String()
}

func buildFileAccessProbes(cgroupPath string, workdir string, eventMarker string, fieldMarker string, probes probeConfig) string {
	normWorkdir := NormalizeWorkdir(workdir)
	spec := defaultBPFFileFilterSpec()
	secOpenMode := probes.effectiveSecOpenMode()
	withFileSeq := secOpenMode != secOpenNone

	buildBody := func(ptrFn string, withDirHints bool) string {
		match := func(prefix string) string {
			return bpfPrefixMatch("$addr", ptrFn, prefix)
		}

		// Group write-skip prefixes by their 4-byte prefix word for compact BPF checks.
		// Reuse $emit (1 -> 0 on skip) instead of allocating a separate $skip variable.
		writeBuckets := groupPrefixesByWord(spec.WriteSkipPrefixes)
		var writeSkipLines []string
		if normWorkdir != "/" {
			writeSkipLines = append(writeSkipLines, fmt.Sprintf("        if (%s && !(%s)) { $emit = 0; }", match(normWorkdir+"/"), match(normWorkdir+"/..")))
		}
		for _, bucket := range writeBuckets {
			var checks []string
			for _, prefix := range bucket.prefixes {
				checks = append(checks, match(prefix))
			}
			writeSkipLines = append(writeSkipLines, fmt.Sprintf("        if ($emit == 1 && $w0 == 0x%x && (%s)) { $emit = 0; }", bucket.word, strings.Join(checks, " || ")))
		}

		// Group absolute read prefixes by 4-byte prefix word.
		readBuckets := groupPrefixesByWord(spec.AbsoluteReadPrefixes)
		var rootReadSkipChecks []string
		for _, skipPrefix := range spec.RootReadSkipPrefixes {
			rootReadSkipChecks = append(rootReadSkipChecks, "!("+match(skipPrefix)+")")
		}
		var readLines []string
		for _, bucket := range readBuckets {
			if bucket.word == leUint32("/roo") {
				cond := match("/root/")
				if len(rootReadSkipChecks) > 0 {
					cond = cond + " && " + strings.Join(rootReadSkipChecks, " && ")
				}
				readLines = append(readLines, fmt.Sprintf("        if ($emit == 0 && $w0 == 0x%x && (%s)) { $emit = 1; }", bucket.word, cond))
				continue
			}
			var checks []string
			for _, prefix := range bucket.prefixes {
				checks = append(checks, match(prefix))
			}
			if bucket.word == leUint32("/pro") && spec.ProcPIDReadEnabled {
				checks = append(checks, fmt.Sprintf("(%s && *(uint8 *)%s($addr + 6) >= 0x30 && *(uint8 *)%s($addr + 6) <= 0x39)", match("/proc/"), ptrFn, ptrFn))
			}
			readLines = append(readLines, fmt.Sprintf("        if ($emit == 0 && $w0 == 0x%x && (%s)) { $emit = 1; }", bucket.word, strings.Join(checks, " || ")))
		}
		if normWorkdir != "/" {
			readLines = append(readLines, fmt.Sprintf("        if ($emit == 0 && %s) { $emit = 1; }", match(normWorkdir+"/..")))
		}

		var relDotLines []string
		for _, prefix := range spec.RelativeDotPrefixes {
			relDotLines = append(relDotLines, fmt.Sprintf("      if ($emit == 0 && %s) { $emit = 1; }", match(prefix)))
		}

		dirHintBlock := ""
		if withDirHints && len(spec.DirHints) > 0 {
			chain := buildDirHintChain(spec.DirHints, "$p0", "$p1", "$p2", "$p3", "$pn0", "$pn1", "$pn2", "$root", "            ", false)
			// Only resolve relative paths against CWD when dfd == AT_FDCWD (-100 / 0xffffff9c).
			dirHintBlock = fmt.Sprintf(`      if ($dfd == 0xffffff9c) {
        $fs = curtask->fs;
        if ($fs != 0) {
          $root = $fs->root.dentry;
          $p0 = $fs->pwd.dentry;
          if ($p0 != 0) {
            $p1 = $p0->d_parent;
            $p2 = $p1;
            if ($p1 != 0) { $p2 = $p1->d_parent; }
            $p3 = $p2;
            if ($p2 != 0) { $p3 = $p2->d_parent; }
            $pn0 = (uint64)$p0->d_name.name;
            $pn1 = (uint64)0;
            $pn2 = (uint64)0;
            if ($p1 != 0) { $pn1 = (uint64)$p1->d_name.name; }
            if ($p2 != 0) { $pn2 = (uint64)$p2->d_name.name; }
%s
          }
        }
        if ($dir_hint != 0) {
          $emit = 1;
        }
      }
`, chain)
		}

		fileSeqSetup := ""
		emitStmt := fmt.Sprintf(`      printf("%s\tfile\t%%llu\t%%llu\t%%llu\t%%s\t%s\t%%s\n", nsecs, $flags, $dir_hint, comm, str(%s($addr)));`, eventMarker, fieldMarker, ptrFn)
		if withFileSeq {
			fileSeqSetup = "  @file_seq[(uint64)curtask] += 1;\n"
			emitStmt = fmt.Sprintf(`      printf("%s\tfile_raw\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t%s\t%%s\n", nsecs, (uint64)curtask, (uint64)@file_seq[(uint64)curtask], $flags, $dir_hint, comm, str(%s($addr)));`, eventMarker, fieldMarker, ptrFn)
		}

		// Filter paths using scalar integer prefix loads so the probe never allocates
		// a second string buffer on the 512-byte BPF stack; str(...) is called once
		// inside printf only for matching events.
		return fmt.Sprintf(`%s  if ($addr != 0) {
    $b0 = *(uint8 *)%s($addr);
    $emit = 0;
    $dir_hint = (uint64)0;
    if ($b0 == 0x2f) {
      $w0 = *(uint32 *)%s($addr);
      if (($flags & %d) != 0) {
        $emit = 1;
%s
      }
      if ($emit == 0) {
%s
      }
    } else {
      if ($b0 == 0x2e) {
%s
      }
%s    }
    if ($emit == 1) {
%s
    }
  }`,
			fileSeqSetup,
			ptrFn, ptrFn, LinuxOpenWriteFlags,
			strings.Join(writeSkipLines, "\n"),
			strings.Join(readLines, "\n"),
			strings.Join(relDotLines, "\n"),
			dirHintBlock,
			emitStmt,
		)
	}

	var sections []string
	switch probes.fileMode {
	case fileProbeFilpOpen:
		// Hook do_filp_open so open, openat, openat2, and creat all flow through one
		// kernel-memory probe that is architecture-independent and immune to the Linux 7.0
		// syscall-enter tracepoint CPU 0 restriction.
		sections = append(sections, fmt.Sprintf(`kprobe:do_filp_open
/cgroup == cgroupid(%q)/
{
  if (arg1 != 0 && arg2 != 0) {
    $dfd = (uint64)(uint32)arg0;
    $fn = (struct filename *)arg1;
    $op = (struct open_flags *)arg2;
    $addr = (uint64)$fn->name;
    $flags = (uint64)(uint32)$op->open_flag;
%s
  }
}`, cgroupPath, buildBody("kptr", probes.hasTaskFSPwd)))
	case fileProbeKprobeAMD64:
		body := buildBody("uptr", probes.hasTaskFSPwd)
		sections = append(sections, fmt.Sprintf(`kprobe:__x64_sys_openat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $dfd = (uint64)(uint32)$regs->di;
  $addr = (uint64)$regs->si;
  $flags = (uint64)(uint32)$regs->dx;
%s
}`, cgroupPath, body))
		if probes.hasOpenKprobe {
			sections = append(sections, fmt.Sprintf(`kprobe:__x64_sys_open
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $dfd = (uint64)0xffffff9c;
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
  $dfd = (uint64)(uint32)$regs->di;
  $addr = (uint64)$regs->si;
  $how = (uint64)$regs->dx;
  $flags = (uint64)0;
  if ($how != 0) {
    $flags = *(uint64 *)uptr($how);
  }
%s
}`, cgroupPath, body))
		}
	case fileProbeKprobeARM64:
		body := buildBody("uptr", probes.hasTaskFSPwd)
		sections = append(sections, fmt.Sprintf(`kprobe:__arm64_sys_openat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $dfd = (uint64)(uint32)$regs->regs[0];
  $addr = (uint64)$regs->regs[1];
  $flags = (uint64)(uint32)$regs->regs[2];
%s
}`, cgroupPath, body))
		if probes.hasOpenat2Kprobe {
			sections = append(sections, fmt.Sprintf(`kprobe:__arm64_sys_openat2
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  $dfd = (uint64)(uint32)$regs->regs[0];
  $addr = (uint64)$regs->regs[1];
  $how = (uint64)$regs->regs[2];
  $flags = (uint64)0;
  if ($how != 0) {
    $flags = *(uint64 *)uptr($how);
  }
%s
}`, cgroupPath, body))
		}
	default:
		sections = append(sections, fmt.Sprintf(`tracepoint:syscalls:sys_enter_openat
/cgroup == cgroupid(%q)/
{
  $addr = (uint64)args.filename;
  $flags = (uint64)(uint32)args.flags;
%s
}`, cgroupPath, buildBody("uptr", false)))
	}

	switch secOpenMode {
	case secOpenDpath:
		if probes.securityFileOpenPathExpr != "" {
			sections = append(sections, buildSecurityFileOpenProbe(cgroupPath, eventMarker, fieldMarker, probes.securityFileOpenPathExpr))
		}
	case secOpenDentryHint:
		sections = append(sections, buildSecurityFileOpenDentryHintProbe(cgroupPath, eventMarker, fieldMarker))
	}

	return strings.Join(sections, "\n\n")
}

func buildSecurityFileOpenProbe(cgroupPath string, eventMarker string, fieldMarker string, pathExpr string) string {
	spec := defaultBPFFileFilterSpec()
	baseChain := buildBasenameMatchChain(spec.SecurityOpenSensitiveBasenames, "$n0", "        ")

	var dirChecks []string
	for _, nameVar := range []string{"$n0", "$n1", "$n2", "$n3", "$n4"} {
		var perLevel []string
		for _, seg := range spec.SecurityOpenSensitiveDirSegments {
			perLevel = append(perLevel, fmt.Sprintf("          if ($emit == 0 && %s) { $emit = 1; }", bpfExactCStringMatch(nameVar, "kptr", seg)))
		}
		for _, prefix := range spec.SecurityOpenSensitiveDirPrefixes {
			perLevel = append(perLevel, fmt.Sprintf("          if ($emit == 0 && %s) { $emit = 1; }", bpfPrefixMatch(nameVar, "kptr", prefix)))
		}
		dirChecks = append(dirChecks, fmt.Sprintf("        if ($emit == 0 && %s != 0) {\n%s\n        }", nameVar, strings.Join(perLevel, "\n")))
	}

	tmpMatch1 := bpfExactCStringMatch("$n1", "kptr", "tmp")
	tmpMatch2 := bpfExactCStringMatch("$n2", "kptr", "tmp")
	tmpMatch3 := bpfExactCStringMatch("$n3", "kptr", "tmp")
	varMatch2 := bpfExactCStringMatch("$n2", "kptr", "var")
	varMatch3 := bpfExactCStringMatch("$n3", "kptr", "var")

	// Resolve symlinks, relative chdir/openat paths, and mountpoints via bpf_d_path().
	// path(...) is called once inside printf only for matching opens to stay well within
	// the 512-byte BPF stack limit on stack-backed bpftrace releases.
	return fmt.Sprintf(`kfunc:security_file_open
/cgroup == cgroupid(%q)/
{
  $f = args.file;
  if ($f != 0) {
    $flags = (uint64)(uint32)$f->f_flags;
    $emit = 0;
    $d0 = $f->f_path.dentry;
    if ($d0 != 0) {
      $d1 = $d0->d_parent;
      $d2 = $d1;
      if ($d1 != 0) { $d2 = $d1->d_parent; }
      $d3 = $d2;
      if ($d2 != 0) { $d3 = $d2->d_parent; }
      $d4 = $d3;
      if ($d3 != 0) { $d4 = $d3->d_parent; }
      $n0 = (uint64)$d0->d_name.name;
      $n1 = (uint64)0;
      $n2 = (uint64)0;
      $n3 = (uint64)0;
      $n4 = (uint64)0;
      if ($d1 != 0) { $n1 = (uint64)$d1->d_name.name; }
      if ($d2 != 0) { $n2 = (uint64)$d2->d_name.name; }
      if ($d3 != 0) { $n3 = (uint64)$d3->d_name.name; }
      if ($d4 != 0) { $n4 = (uint64)$d4->d_name.name; }
      if (($flags & %d) != 0) {
        $skip = 0;
        $fs = curtask->fs;
        if ($fs != 0) {
          $root = $fs->root.dentry;
          if ($skip == 0 && $n1 != 0 && $d2 == $root && %s) { $skip = 1; }
          if ($skip == 0 && $n2 != 0 && $d3 == $root && %s) { $skip = 1; }
          if ($skip == 0 && $n3 != 0 && $d4 == $root && %s) { $skip = 1; }
          if ($skip == 0 && $n1 != 0 && $n2 != 0 && $d3 == $root && %s && %s) { $skip = 1; }
          if ($skip == 0 && $n2 != 0 && $n3 != 0 && $d4 == $root && %s && %s) { $skip = 1; }
        }
        if ($skip == 0) {
          $emit = 1;
        }
      }
      if ($emit == 0 && $n0 != 0) {
%s
      }
%s
    }
    if ($emit == 1) {
      printf("%s\tfile_resolved\t%%llu\t%%llu\t%%llu\t%%llu\t0\t%%s\t%s\t%%s\n", nsecs, (uint64)curtask, (uint64)@file_seq[(uint64)curtask], $flags, comm, %s);
    }
  }
}`,
		cgroupPath, LinuxOpenWriteFlags,
		tmpMatch1, tmpMatch2, tmpMatch3,
		tmpMatch1, varMatch2, tmpMatch2, varMatch3,
		baseChain,
		strings.Join(dirChecks, "\n"),
		eventMarker, fieldMarker, pathExpr,
	)
}

func buildSecurityFileOpenDentryHintProbe(cgroupPath string, eventMarker string, fieldMarker string) string {
	spec := defaultBPFFileFilterSpec()
	dirHintChain := buildDirHintChain(spec.DirHints, "$d1", "$d2", "$d3", "$d4", "$n1", "$n2", "$n3", "$root", "        ", true)
	baseChain := buildBasenameMatchChain(spec.SecurityOpenSensitiveBasenames, "$n0", "            ")
	environMatch := bpfExactCStringMatch("$n0", "kptr", "environ")

	// Portable symlink and openat(dirfd)/chdir resolver for kernels or bpftrace
	// builds where bpf_d_path() is unavailable. Uses only scalar dentry-chain checks
	// and a single str(kptr($n0)) call inside printf to stay within the 512-byte BPF stack.
	return fmt.Sprintf(`kprobe:security_file_open
/cgroup == cgroupid(%q)/
{
  $f = (struct file *)arg0;
  if ($f != 0) {
    $flags = (uint64)(uint32)$f->f_flags;
    $emit = 0;
    $dir_hint = (uint64)0;
    $d0 = $f->f_path.dentry;
    if ($d0 != 0) {
      $n0 = (uint64)$d0->d_name.name;
      $d1 = $d0->d_parent;
      $fs = curtask->fs;
      if ($d1 != 0 && $fs != 0) {
        $root = $fs->root.dentry;
        $d2 = $d1->d_parent;
        $d3 = $d2;
        if ($d2 != 0) { $d3 = $d2->d_parent; }
        $d4 = $d3;
        if ($d3 != 0) { $d4 = $d3->d_parent; }
        $n1 = (uint64)$d1->d_name.name;
        $n2 = (uint64)0;
        $n3 = (uint64)0;
        if ($d2 != 0) { $n2 = (uint64)$d2->d_name.name; }
        if ($d3 != 0) { $n3 = (uint64)$d3->d_name.name; }
%s
        if ($dir_hint == 0 && $n0 != 0 && $n1 != 0 && $d2 != 0 && $d2 == $d3 && %s && *(uint8 *)kptr($n1) >= 0x30 && *(uint8 *)kptr($n1) <= 0x39 && $d0->d_sb != 0 && $d0->d_sb->s_magic == 0x9fa0) {
          $dir_hint = %d;
          $emit = 1;
        }
        if ($dir_hint != 0 && $emit == 0) {
          if (($flags & %d) != 0) {
            $emit = 1;
          } else if ($n0 != 0) {
%s
          }
        }
      }
      if ($emit == 1 && $n0 != 0) {
        printf("%s\tfile_resolved\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%s\t%s\t%%s\n", nsecs, (uint64)curtask, (uint64)@file_seq[(uint64)curtask], $flags, $dir_hint, comm, str(kptr($n0)));
      }
    }
  }
}`,
		cgroupPath,
		dirHintChain,
		environMatch,
		FileDirHintProcSelf,
		LinuxOpenWriteFlags,
		baseChain,
		eventMarker, fieldMarker,
	)
}

type prefixWordBucket struct {
	key      string
	word     uint32
	prefixes []string
}

func groupPrefixesByWord(prefixes []string) []prefixWordBucket {
	byKey := map[string]*prefixWordBucket{}
	var keys []string
	for _, prefix := range prefixes {
		if len(prefix) < 4 {
			continue
		}
		key := prefix[:4]
		bucket, ok := byKey[key]
		if !ok {
			bucket = &prefixWordBucket{
				key:  key,
				word: leUint32(key),
			}
			byKey[key] = bucket
			keys = append(keys, key)
		}
		bucket.prefixes = append(bucket.prefixes, prefix)
	}
	sort.Strings(keys)
	out := make([]prefixWordBucket, 0, len(keys))
	for _, key := range keys {
		out = append(out, *byKey[key])
	}
	return out
}

func bpfExactCStringMatch(addrExpr string, ptrFn string, value string) string {
	return bpfPrefixMatch(addrExpr, ptrFn, value+"\x00")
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
