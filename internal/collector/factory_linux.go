//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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

type bpftraceFactory struct{}

type bpftraceRunCollector struct {
	binary  string
	mu      sync.Mutex
	session *bpftraceSession
}

type bpftraceSession struct {
	cgroupPath  string
	scriptPath  string
	probeMode   execProbeMode
	readyMarker string
	eventPrefix string
	endMarker   string
	cmd         *exec.Cmd
	stderr      *limitedSyncBuffer
	waitDone    chan struct{}
	stdoutDone  chan struct{}
	readyCh     chan struct{}

	mu             sync.Mutex
	readyOnce      sync.Once
	readyWall      time.Time
	readyNsecs     int64
	hasReadyTS     bool
	capturing      bool
	activeStep     string
	stepEvents     []Event
	unmatchedLines []string
	syncToken      string
	syncCh         chan struct{}
	stepSynced     bool
	stdoutErr      error
	waitErr        error
	closed         bool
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

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.session != nil && c.session.cgroupPath != step.ContainerCgroupPath {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.session.stop(stopCtx)
		cancel()
		c.session = nil
	}

	if c.session == nil {
		session, err := startBpftraceSession(ctx, c.binary, step.ContainerCgroupPath)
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

func startBpftraceSession(ctx context.Context, binary string, cgroupPath string) (*bpftraceSession, error) {
	nonce := randomTokenHex(8)
	readyMarker := bpftraceReadyMarkerPrefix + "_" + nonce
	eventMarker := bpftraceEventMarkerPrefix + "_" + nonce
	endMarker := bpftraceEndMarkerPrefix + "_" + nonce
	eventPrefix := eventMarker + "\t"
	probeMode := detectExecProbeMode()

	scriptFile, err := os.CreateTemp("", "limier-bpftrace-*.bt")
	if err != nil {
		return nil, fmt.Errorf("create bpftrace script: %w", err)
	}

	scriptPath := scriptFile.Name()
	if _, err := scriptFile.WriteString(buildBpftraceScript(cgroupPath, readyMarker, eventMarker, endMarker, probeMode)); err != nil {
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
		scriptPath:  scriptPath,
		probeMode:   probeMode,
		readyMarker: readyMarker,
		eventPrefix: eventPrefix,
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
		events[i].Command = strings.TrimRight(events[i].Command, "\r\n")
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

			event, err := s.parseEvent(segment)
			if err != nil {
				s.mu.Lock()
				if s.capturing && s.stdoutErr == nil {
					s.stdoutErr = err
				}
				s.mu.Unlock()
				continue
			}

			s.mu.Lock()
			if s.capturing {
				if s.syncToken != "" && strings.Contains(event.Command, s.syncToken) {
					s.stepSynced = true
					if s.syncCh != nil {
						close(s.syncCh)
						s.syncCh = nil
					}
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
		if s.capturing && len(s.stepEvents) > 0 {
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
	return fmt.Sprintf("probe_mode=%s stderr=%q unmatched_stdout=%q", s.probeMode, stderr, unmatched)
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

func (s *bpftraceSession) parseEvent(payload string) (Event, error) {
	s.mu.Lock()
	hasReadyTS := s.hasReadyTS
	readyWall := s.readyWall
	readyNsecs := s.readyNsecs
	s.mu.Unlock()

	return parseBpftraceEvent(payload, hasReadyTS, readyWall, readyNsecs)
}

func parseBpftraceEvent(line string, hasReadyTS bool, readyWall time.Time, readyNsecs int64) (Event, error) {
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) < 2 {
		return Event{}, fmt.Errorf("parse bpftrace event %q: expected timestamp and command", line)
	}

	nsecs, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return Event{}, fmt.Errorf("parse bpftrace timestamp %q: %w", parts[0], err)
	}

	var executable string
	var argv string
	if len(parts) == 3 {
		executable = strings.TrimSpace(parts[1])
		argv = strings.TrimSpace(parts[2])
	} else {
		argv = strings.TrimSpace(parts[1])
	}

	timestamp := time.Now().UTC()
	if hasReadyTS {
		timestamp = readyWall.Add(time.Duration(nsecs - readyNsecs)).UTC()
	}

	return Event{
		Kind:       EventKindProcessExec,
		Executable: executable,
		Command:    formatExecCommand(executable, argv),
		Timestamp:  timestamp,
	}, nil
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

func detectExecProbeMode() execProbeMode {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return execProbeTracepoint
	}

	switch runtime.GOARCH {
	case "amd64":
		if kernelHasSymbols("__x64_sys_execve", "__x64_sys_execveat") {
			return execProbeKprobeAMD64
		}
	case "arm64":
		if kernelHasSymbols("__arm64_sys_execve", "__arm64_sys_execveat") {
			return execProbeKprobeARM64
		}
	}

	return execProbeTracepoint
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

func buildBpftraceScript(cgroupPath string, readyMarker string, eventMarker string, endMarker string, probeMode execProbeMode) string {
	var execProbes string
	switch probeMode {
	case execProbeKprobeAMD64:
		// Prefer syscall-wrapper kprobes over syscalls:sys_enter_execve* tracepoints:
		// Ubuntu 7.0 (e.g. 7.0.0-1020-azure) and Linux 7.1.6+ carry a perf_syscall_enter()
		// regression that restricts faultable syscall-enter tracepoints to CPU 0 only.
		execProbes = fmt.Sprintf(`kprobe:__x64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\t%%llu\t%%s\t", nsecs, str(uptr($regs->di)));
  join(uptr($regs->si), " ");
}

kprobe:__x64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\t%%llu\t%%s\t", nsecs, str(uptr($regs->si)));
  join(uptr($regs->dx), " ");
}`, cgroupPath, eventMarker, cgroupPath, eventMarker)
	case execProbeKprobeARM64:
		execProbes = fmt.Sprintf(`kprobe:__arm64_sys_execve
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\t%%llu\t%%s\t", nsecs, str(uptr($regs->regs[0])));
  join(uptr($regs->regs[1]), " ");
}

kprobe:__arm64_sys_execveat
/cgroup == cgroupid(%q)/
{
  $regs = (struct pt_regs *)arg0;
  printf("%s\t%%llu\t%%s\t", nsecs, str(uptr($regs->regs[1])));
  join(uptr($regs->regs[2]), " ");
}`, cgroupPath, eventMarker, cgroupPath, eventMarker)
	default:
		execProbes = fmt.Sprintf(`tracepoint:syscalls:sys_enter_execve,
tracepoint:syscalls:sys_enter_execveat
/cgroup == cgroupid(%q)/
{
  printf("%s\t%%llu\t%%s\t", nsecs, str(args.filename));
  join(args.argv, " ");
}`, cgroupPath, eventMarker)
	}

	return fmt.Sprintf(`%s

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
`, execProbes, readyMarker, endMarker)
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
