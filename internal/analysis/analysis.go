package analysis

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/room215/limier/internal/collector"
	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/rules"
	"github.com/room215/limier/internal/verdict"
)

type Result struct {
	Findings               []report.Finding
	RuleHits               []report.RuleHit
	TechnicalVerdict       verdict.Technical
	OperatorRecommendation verdict.Recommendation
	Diagnostic             *report.Diagnostic
}

func AssessSide(runs []report.Run) (report.SideSummary, bool) {
	summary := report.SideSummary{
		RunCount: len(runs),
	}

	if len(runs) == 0 {
		return summary, false
	}

	reference := signature(runs[0])
	summary.StepCount = len(runs[0].Steps)
	summary.ExitCode = runs[0].ExitCode
	summary.EventCounts = map[string]int{}
	for _, event := range runs[0].Events {
		summary.EventCounts[event.Kind]++
	}

	for _, run := range runs[1:] {
		if signature(run) != reference {
			return summary, false
		}
	}

	return summary, true
}

func Evaluate(baseline report.Side, candidate report.Side, expectedExitCode int, ruleSet rules.File) Result {
	if !baseline.Stable {
		return inconclusive(
			report.DiagnosticCategoryStability,
			"baseline_repeats_unstable",
			"baseline output changed between repeated runs",
			"Rerun after making the baseline scenario deterministic enough to produce the same output on repeated runs.",
		)
	}

	if !candidate.Stable {
		return inconclusive(
			report.DiagnosticCategoryStability,
			"candidate_repeats_unstable",
			"candidate output changed between repeated runs",
			"Rerun after making the candidate scenario deterministic enough to produce the same output on repeated runs.",
		)
	}

	if len(baseline.Runs) == 0 {
		return inconclusive(
			report.DiagnosticCategoryExecution,
			"baseline_produced_no_runs",
			"baseline produced no runs",
			"Inspect the baseline evidence and confirm the scenario actually executed inside the fixture.",
		)
	}

	if len(candidate.Runs) == 0 {
		return inconclusive(
			report.DiagnosticCategoryExecution,
			"candidate_produced_no_runs",
			"candidate produced no runs",
			"Inspect the candidate evidence and confirm the scenario actually executed inside the fixture.",
		)
	}

	baselineRepresentative := baseline.Runs[0]
	candidateRepresentative := candidate.Runs[0]

	if baselineRepresentative.ExitCode != expectedExitCode {
		return inconclusive(
			report.DiagnosticCategoryExecution,
			"baseline_diverged_from_success_criteria",
			fmt.Sprintf("baseline diverged from the scenario success criteria: expected exit code %d, got %d", expectedExitCode, baselineRepresentative.ExitCode),
			"Fix the baseline scenario or its success criteria before trusting the comparison result.",
		)
	}

	findings := compareRuns(baselineRepresentative, candidateRepresentative, expectedExitCode)
	if len(findings) == 0 {
		return Result{
			TechnicalVerdict:       verdict.TechnicalNoDiff,
			OperatorRecommendation: verdict.RecommendationGoodToGo,
		}
	}

	findings, ruleHits := applyRules(findings, ruleSet)

	hasUnsuppressed := false
	hasHardBlock := false
	for _, finding := range findings {
		if !finding.Suppressed {
			hasUnsuppressed = true
		}
	}

	for _, hit := range ruleHits {
		if hit.Category == "hard_block" {
			hasHardBlock = true
			break
		}
	}

	switch {
	case hasHardBlock:
		return Result{
			Findings:               findings,
			RuleHits:               ruleHits,
			TechnicalVerdict:       verdict.TechnicalSuspiciousDiff,
			OperatorRecommendation: verdict.RecommendationBlock,
		}
	case hasUnsuppressed:
		return Result{
			Findings:               findings,
			RuleHits:               ruleHits,
			TechnicalVerdict:       verdict.TechnicalUnexpectedDiff,
			OperatorRecommendation: verdict.RecommendationNeedsReview,
		}
	default:
		return Result{
			Findings:               findings,
			RuleHits:               ruleHits,
			TechnicalVerdict:       verdict.TechnicalExpectedDiff,
			OperatorRecommendation: verdict.RecommendationGoodToGo,
		}
	}
}

func inconclusive(category report.DiagnosticCategory, code string, message string, suggestedAction string) Result {
	finding := report.Finding{
		ID:      "finding-1",
		Kind:    "inconclusive_run",
		Message: message,
	}

	return Result{
		Findings:               []report.Finding{finding},
		TechnicalVerdict:       verdict.TechnicalInconclusive,
		OperatorRecommendation: verdict.RecommendationRerun,
		Diagnostic: report.NewDiagnostic(
			category,
			code,
			message,
			suggestedAction,
		),
	}
}

func compareRuns(baseline report.Run, candidate report.Run, expectedExitCode int) []report.Finding {
	var findings []report.Finding

	if candidate.ExitCode != expectedExitCode {
		findings = append(findings, report.Finding{
			ID:             nextFindingID(len(findings)),
			Kind:           "candidate_failed_or_diverged",
			Message:        fmt.Sprintf("candidate diverged from the scenario success criteria: expected exit code %d, got %d", expectedExitCode, candidate.ExitCode),
			BaselineValue:  fmt.Sprintf("%d", baseline.ExitCode),
			CandidateValue: fmt.Sprintf("%d", candidate.ExitCode),
		})
	}

	if len(baseline.Steps) != len(candidate.Steps) {
		findings = append(findings, report.Finding{
			ID:             nextFindingID(len(findings)),
			Kind:           "step_count_changed",
			Message:        fmt.Sprintf("scenario step count changed from %d to %d", len(baseline.Steps), len(candidate.Steps)),
			BaselineValue:  fmt.Sprintf("%d", len(baseline.Steps)),
			CandidateValue: fmt.Sprintf("%d", len(candidate.Steps)),
		})
	}

	sharedSteps := min(len(baseline.Steps), len(candidate.Steps))
	for index := 0; index < sharedSteps; index++ {

		baselineStep := baseline.Steps[index]
		candidateStep := candidate.Steps[index]

		if baselineStep.ExitCode != candidateStep.ExitCode {
			findings = append(findings, report.Finding{
				ID:             nextFindingID(len(findings)),
				Kind:           "step_exit_code_changed",
				Step:           candidateStep.Name,
				Phase:          candidateStep.Intent,
				Message:        fmt.Sprintf("step %q exit code changed from %d to %d", candidateStep.Name, baselineStep.ExitCode, candidateStep.ExitCode),
				BaselineValue:  fmt.Sprintf("%d", baselineStep.ExitCode),
				CandidateValue: fmt.Sprintf("%d", candidateStep.ExitCode),
				Evidence:       evidencePaths(baselineStep.Evidence.Stdout.Path, baselineStep.Evidence.Stderr.Path, candidateStep.Evidence.Stdout.Path, candidateStep.Evidence.Stderr.Path),
			})
		}

		if outputChanged(baselineStep.Stdout, candidateStep.Stdout) {
			findings = append(findings, report.Finding{
				ID:             nextFindingID(len(findings)),
				Kind:           "step_stdout_changed",
				Step:           candidateStep.Name,
				Phase:          candidateStep.Intent,
				Message:        fmt.Sprintf("step %q stdout changed", candidateStep.Name),
				BaselineValue:  describeOutput(baselineStep.Stdout),
				CandidateValue: describeOutput(candidateStep.Stdout),
				Evidence:       evidencePaths(baselineStep.Evidence.Stdout.Path, candidateStep.Evidence.Stdout.Path),
			})
		}

		if outputChanged(baselineStep.Stderr, candidateStep.Stderr) {
			findings = append(findings, report.Finding{
				ID:             nextFindingID(len(findings)),
				Kind:           "step_stderr_changed",
				Step:           candidateStep.Name,
				Phase:          candidateStep.Intent,
				Message:        fmt.Sprintf("step %q stderr changed", candidateStep.Name),
				BaselineValue:  describeOutput(baselineStep.Stderr),
				CandidateValue: describeOutput(candidateStep.Stderr),
				Evidence:       evidencePaths(baselineStep.Evidence.Stderr.Path, candidateStep.Evidence.Stderr.Path),
			})
		}
	}

	findings = append(findings, compareExecEvents(baseline, candidate, len(findings))...)
	findings = append(findings, compareNetworkEvents(baseline, candidate, len(findings))...)
	findings = append(findings, compareFileAccessEvents(baseline, candidate, len(findings))...)

	return findings
}

func applyRules(findings []report.Finding, ruleSet rules.File) ([]report.Finding, []report.RuleHit) {
	var hits []report.RuleHit

	for index, finding := range findings {
		for _, rule := range ruleSet.Suppress {
			if matches(rule, finding) {
				findings[index].Suppressed = true
				hits = append(hits, report.RuleHit{
					RuleID:    rule.ID,
					Category:  "suppress",
					FindingID: finding.ID,
					Reason:    rule.Reason,
				})
			}
		}
	}

	for index, finding := range findings {
		if findings[index].Suppressed {
			continue
		}

		for _, rule := range ruleSet.Review {
			if matches(rule, findings[index]) {
				hits = append(hits, report.RuleHit{
					RuleID:    rule.ID,
					Category:  "review",
					FindingID: finding.ID,
					Reason:    rule.Reason,
				})
			}
		}

		for _, rule := range ruleSet.HardBlock {
			if matches(rule, findings[index]) {
				hits = append(hits, report.RuleHit{
					RuleID:    rule.ID,
					Category:  "hard_block",
					FindingID: finding.ID,
					Reason:    rule.Reason,
				})
			}
		}
	}

	return findings, hits
}

func matches(rule rules.Rule, finding report.Finding) bool {
	if rule.Finding != finding.Kind {
		return false
	}

	if strings.TrimSpace(rule.Step) != "" && rule.Step != finding.Step {
		return false
	}

	return rule.MatchMessage(finding.Message)
}

type execEventKey struct {
	Step       string
	Executable string
	ArgvKey    string
	Command    string
}

type execObservation struct {
	Count int
	Argv  []string
}

func compareExecEvents(baseline report.Run, candidate report.Run, existingFindings int) []report.Finding {
	baselineObs := countExecEvents(baseline.Events)
	candidateObs := countExecEvents(candidate.Events)
	stepPhases := stepPhases(baseline, candidate)

	keys := make([]execEventKey, 0, len(baselineObs)+len(candidateObs))
	seen := map[execEventKey]struct{}{}
	for key := range baselineObs {
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	for key := range candidateObs {
		if _, ok := seen[key]; ok {
			continue
		}
		keys = append(keys, key)
	}

	sort.Slice(keys, func(i int, j int) bool {
		if keys[i].Step != keys[j].Step {
			return keys[i].Step < keys[j].Step
		}
		if keys[i].Command != keys[j].Command {
			return keys[i].Command < keys[j].Command
		}
		if keys[i].Executable != keys[j].Executable {
			return keys[i].Executable < keys[j].Executable
		}
		return keys[i].ArgvKey < keys[j].ArgvKey
	})

	findings := make([]report.Finding, 0, len(keys))
	for _, key := range keys {
		baseObs := baselineObs[key]
		candObs := candidateObs[key]
		baselineCount := 0
		if baseObs != nil {
			baselineCount = baseObs.Count
		}
		candidateCount := 0
		if candObs != nil {
			candidateCount = candObs.Count
		}

		var argv []string
		if candObs != nil && len(candObs.Argv) > 0 {
			argv = cloneStrings(candObs.Argv)
		} else if baseObs != nil && len(baseObs.Argv) > 0 {
			argv = cloneStrings(baseObs.Argv)
		}

		switch {
		case baselineCount == 0 && candidateCount > 0:
			findings = append(findings, report.Finding{
				ID:             nextFindingID(existingFindings + len(findings)),
				Kind:           "new_process_exec",
				Step:           key.Step,
				Phase:          stepPhases[key.Step],
				Executable:     key.Executable,
				Argv:           argv,
				Message:        fmt.Sprintf("candidate executed a new process during step %q: %s", key.Step, key.Command),
				BaselineValue:  fmt.Sprintf("%d", baselineCount),
				CandidateValue: fmt.Sprintf("%d", candidateCount),
				Evidence:       evidencePaths(baseline.EventsPath, candidate.EventsPath),
			})
		case baselineCount > 0 && candidateCount == 0:
			findings = append(findings, report.Finding{
				ID:             nextFindingID(existingFindings + len(findings)),
				Kind:           "missing_process_exec",
				Step:           key.Step,
				Phase:          stepPhases[key.Step],
				Executable:     key.Executable,
				Argv:           argv,
				Message:        fmt.Sprintf("candidate no longer executed a process during step %q: %s", key.Step, key.Command),
				BaselineValue:  fmt.Sprintf("%d", baselineCount),
				CandidateValue: fmt.Sprintf("%d", candidateCount),
				Evidence:       evidencePaths(baseline.EventsPath, candidate.EventsPath),
			})
		case baselineCount != candidateCount:
			findings = append(findings, report.Finding{
				ID:             nextFindingID(existingFindings + len(findings)),
				Kind:           "process_exec_count_changed",
				Step:           key.Step,
				Phase:          stepPhases[key.Step],
				Executable:     key.Executable,
				Argv:           argv,
				Message:        fmt.Sprintf("process execution count changed during step %q: %s", key.Step, key.Command),
				BaselineValue:  fmt.Sprintf("%d", baselineCount),
				CandidateValue: fmt.Sprintf("%d", candidateCount),
				Evidence:       evidencePaths(baseline.EventsPath, candidate.EventsPath),
			})
		}
	}

	return findings
}

func countExecEvents(events []collector.Event) map[execEventKey]*execObservation {
	counts := map[execEventKey]*execObservation{}
	for _, event := range events {
		if event.Kind != collector.EventKindProcessExec {
			continue
		}
		key, argv := normalizeExecEvent(event)
		obs, ok := counts[key]
		if !ok {
			obs = &execObservation{Argv: argv}
			counts[key] = obs
		}
		obs.Count++
	}

	return counts
}

func normalizeExecEvent(event collector.Event) (execEventKey, []string) {
	execPath := strings.TrimSpace(event.Executable)
	argv := cloneStrings(event.Argv)
	cmd := event.Command
	if cmd == "" && len(argv) > 0 {
		cmd = strings.Join(argv, " ")
	}
	argvKey := ""
	if len(argv) > 0 {
		argvKey = strings.Join(argv, "\x00")
	}
	return execEventKey{
		Step:       event.Step,
		Executable: execPath,
		ArgvKey:    argvKey,
		Command:    cmd,
	}, argv
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

type networkEventKey struct {
	Step     string
	Protocol string
	Port     int
	Scope    string
	Address  string
}

type networkConnTuple struct {
	Protocol string
	Address  string
	Process  string
}

type networkObservation struct {
	Addresses   map[string]struct{}
	Processes   map[string]struct{}
	Protocols   map[string]struct{}
	Connections map[networkConnTuple]struct{}
}

func normalizeNetworkEvent(event collector.Event) (networkEventKey, string, string, string, bool) {
	if event.Kind != collector.EventKindNetworkConnect {
		return networkEventKey{}, "", "", "", false
	}

	proto := strings.ToLower(strings.TrimSpace(event.Protocol))
	addr := strings.TrimSpace(event.Address)
	scope := strings.TrimSpace(event.Scope)
	port := event.Port

	if scope == "" || proto == "" {
		classifiedProto, classifiedAddr, classifiedScope, ok := collector.ClassifyNetworkConnect(proto, addr, port)
		if !ok {
			return networkEventKey{}, "", "", "", false
		}
		proto = classifiedProto
		addr = classifiedAddr
		if scope == "" {
			scope = classifiedScope
		}
	}

	if port <= 0 || proto == "" {
		return networkEventKey{}, "", "", "", false
	}

	key := networkEventKey{
		Step:     event.Step,
		Protocol: proto,
		Port:     port,
		Scope:    scope,
	}
	switch scope {
	case collector.NetworkScopeDNS:
		// Normalize DNS across UDP/TCP and resolver failover IPs so benign installs stay deterministic.
		key.Protocol = "dns"
		key.Port = 53
		key.Address = ""
	case collector.NetworkScopeExternal:
		// Omit external CDN IP addresses from the diff/stability key while preserving them in evidence and messages.
		key.Address = ""
	default:
		// Preserve exact address for metadata, loopback, and private network targets.
		key.Address = addr
	}

	return key, proto, addr, strings.TrimSpace(event.Process), true
}

func compareNetworkEvents(baseline report.Run, candidate report.Run, existingFindings int) []report.Finding {
	baselineKeys := map[networkEventKey]struct{}{}
	for _, event := range baseline.Events {
		if key, _, _, _, ok := normalizeNetworkEvent(event); ok {
			baselineKeys[key] = struct{}{}
		}
	}

	candidateObs := map[networkEventKey]*networkObservation{}
	for _, event := range candidate.Events {
		key, proto, addr, process, ok := normalizeNetworkEvent(event)
		if !ok {
			continue
		}
		obs, exists := candidateObs[key]
		if !exists {
			obs = &networkObservation{
				Addresses:   map[string]struct{}{},
				Processes:   map[string]struct{}{},
				Protocols:   map[string]struct{}{},
				Connections: map[networkConnTuple]struct{}{},
			}
			candidateObs[key] = obs
		}
		if addr != "" {
			obs.Addresses[addr] = struct{}{}
		}
		if process != "" {
			obs.Processes[process] = struct{}{}
		}
		if proto != "" {
			obs.Protocols[proto] = struct{}{}
		}
		obs.Connections[networkConnTuple{
			Protocol: proto,
			Address:  addr,
			Process:  process,
		}] = struct{}{}
	}

	var newKeys []networkEventKey
	for key := range candidateObs {
		if _, exists := baselineKeys[key]; !exists {
			newKeys = append(newKeys, key)
		}
	}

	sort.Slice(newKeys, func(i int, j int) bool {
		if newKeys[i].Step != newKeys[j].Step {
			return newKeys[i].Step < newKeys[j].Step
		}
		if newKeys[i].Scope != newKeys[j].Scope {
			return newKeys[i].Scope < newKeys[j].Scope
		}
		if newKeys[i].Protocol != newKeys[j].Protocol {
			return newKeys[i].Protocol < newKeys[j].Protocol
		}
		if newKeys[i].Port != newKeys[j].Port {
			return newKeys[i].Port < newKeys[j].Port
		}
		return newKeys[i].Address < newKeys[j].Address
	})

	stepPhases := stepPhases(baseline, candidate)
	findings := make([]report.Finding, 0, len(newKeys))
	for _, key := range newKeys {
		obs := candidateObs[key]
		addresses := sortedMapKeys(obs.Addresses)
		processes := sortedMapKeys(obs.Processes)
		protocols := sortedMapKeys(obs.Protocols)

		protoLabel := key.Protocol
		if len(protocols) > 0 && key.Scope == collector.NetworkScopeDNS {
			protoLabel = strings.Join(protocols, "/")
		}

		target := fmt.Sprintf("%s port %d", key.Protocol, key.Port)
		if key.Address != "" {
			target = fmt.Sprintf("%s %s", key.Protocol, formatHostPort(key.Address, key.Port))
		}

		meta := []string{fmt.Sprintf("scope: %s", key.Scope)}
		if key.Address == "" && len(addresses) > 0 {
			meta = append(meta, "address: "+summarizeValues(addresses, 3))
		}
		if len(processes) > 0 {
			meta = append(meta, "process: "+summarizeValues(processes, 3))
		}

		candidateValue := target
		if len(addresses) > 0 {
			endpointSet := map[string]struct{}{}
			for conn := range obs.Connections {
				if conn.Address == "" {
					continue
				}
				p := conn.Protocol
				if p == "" {
					p = protoLabel
				}
				endpointSet[fmt.Sprintf("%s %s", p, formatHostPort(conn.Address, key.Port))] = struct{}{}
			}
			if len(endpointSet) > 0 {
				candidateValue = summarizeValues(sortedMapKeys(endpointSet), 3)
			}
		}

		primaryProtocol := protoLabel
		primaryAddress := key.Address
		primaryProcess := ""
		if rep, ok := selectRepresentativeNetworkConn(obs.Connections); ok {
			if rep.Protocol != "" {
				primaryProtocol = rep.Protocol
			}
			if primaryAddress == "" {
				primaryAddress = rep.Address
			}
			primaryProcess = rep.Process
		}

		findings = append(findings, report.Finding{
			ID:             nextFindingID(existingFindings + len(findings)),
			Kind:           "new_network_connect",
			Step:           key.Step,
			Phase:          stepPhases[key.Step],
			Scope:          key.Scope,
			Process:        primaryProcess,
			Protocol:       primaryProtocol,
			Address:        primaryAddress,
			Port:           key.Port,
			Message:        fmt.Sprintf("candidate opened a new outbound network connection during step %q: %s (%s)", key.Step, target, strings.Join(meta, ", ")),
			BaselineValue:  "none",
			CandidateValue: candidateValue,
			Evidence:       evidencePaths(baseline.EventsPath, candidate.EventsPath),
		})
	}

	return findings
}

func selectRepresentativeNetworkConn(conns map[networkConnTuple]struct{}) (networkConnTuple, bool) {
	if len(conns) == 0 {
		return networkConnTuple{}, false
	}
	list := make([]networkConnTuple, 0, len(conns))
	for conn := range conns {
		list = append(list, conn)
	}
	sort.Slice(list, func(i, j int) bool {
		if (list[i].Address == "") != (list[j].Address == "") {
			return list[i].Address != ""
		}
		if (list[i].Process == "") != (list[j].Process == "") {
			return list[i].Process != ""
		}
		if list[i].Address != list[j].Address {
			return list[i].Address < list[j].Address
		}
		if list[i].Process != list[j].Process {
			return list[i].Process < list[j].Process
		}
		return list[i].Protocol < list[j].Protocol
	})
	return list[0], true
}

type fileEventKey struct {
	Step   string
	Access string
	Path   string
	Scope  string
}

func normalizeFileEvent(event collector.Event) (fileEventKey, string, bool) {
	if event.Kind != collector.EventKindFileAccess {
		return fileEventKey{}, "", false
	}

	cleanPath := strings.TrimSpace(event.Path)
	access := strings.ToLower(strings.TrimSpace(event.Access))
	scope := strings.TrimSpace(event.Scope)

	if cleanPath == "" {
		return fileEventKey{}, "", false
	}

	if scope == "" || access == "" {
		var flags uint64
		if access == collector.FileAccessWrite || (access == "" && (scope == collector.FileScopeOutsideWorkspaceWrite || scope == collector.FileScopeSystemPersistence)) {
			flags = collector.LinuxOpenWriteFlags
		}
		classifiedPath, classifiedAccess, classifiedScope, ok := collector.ClassifyFileAccess(cleanPath, flags, "")
		if !ok {
			if scope == "" {
				return fileEventKey{}, "", false
			}
			if access == "" {
				if flags != 0 {
					access = collector.FileAccessWrite
				} else {
					access = collector.FileAccessRead
				}
			}
		} else {
			cleanPath = classifiedPath
			if access == "" {
				access = classifiedAccess
			}
			if scope == "" {
				scope = classifiedScope
			}
		}
	}

	return fileEventKey{
		Step:   event.Step,
		Access: access,
		Path:   cleanPath,
		Scope:  scope,
	}, strings.TrimSpace(event.Process), true
}

func compareFileAccessEvents(baseline report.Run, candidate report.Run, existingFindings int) []report.Finding {
	baselineKeys := map[fileEventKey]struct{}{}
	for _, event := range baseline.Events {
		if key, _, ok := normalizeFileEvent(event); ok {
			baselineKeys[key] = struct{}{}
		}
	}

	candidateProcs := map[fileEventKey]map[string]struct{}{}
	for _, event := range candidate.Events {
		key, process, ok := normalizeFileEvent(event)
		if !ok {
			continue
		}
		procs, exists := candidateProcs[key]
		if !exists {
			procs = map[string]struct{}{}
			candidateProcs[key] = procs
		}
		if process != "" {
			procs[process] = struct{}{}
		}
	}

	var newKeys []fileEventKey
	for key := range candidateProcs {
		if _, exists := baselineKeys[key]; !exists {
			newKeys = append(newKeys, key)
		}
	}

	sort.Slice(newKeys, func(i int, j int) bool {
		if newKeys[i].Step != newKeys[j].Step {
			return newKeys[i].Step < newKeys[j].Step
		}
		if newKeys[i].Scope != newKeys[j].Scope {
			return newKeys[i].Scope < newKeys[j].Scope
		}
		if newKeys[i].Path != newKeys[j].Path {
			return newKeys[i].Path < newKeys[j].Path
		}
		return newKeys[i].Access < newKeys[j].Access
	})

	stepPhases := stepPhases(baseline, candidate)
	findings := make([]report.Finding, 0, len(newKeys))
	for _, key := range newKeys {
		processes := sortedMapKeys(candidateProcs[key])
		meta := []string{fmt.Sprintf("scope: %s", key.Scope)}
		if len(processes) > 0 {
			meta = append(meta, "process: "+summarizeValues(processes, 3))
		}

		kind := "new_sensitive_file_access"
		verb := "accessed a sensitive path"
		if key.Scope == collector.FileScopeSystemPersistence || key.Scope == collector.FileScopeOutsideWorkspaceWrite {
			kind = "new_file_write_outside_workspace"
			verb = "wrote outside workspace"
		}

		primaryProcess := ""
		if len(processes) > 0 {
			primaryProcess = processes[0]
		}

		findings = append(findings, report.Finding{
			ID:             nextFindingID(existingFindings + len(findings)),
			Kind:           kind,
			Step:           key.Step,
			Phase:          stepPhases[key.Step],
			Scope:          key.Scope,
			Process:        primaryProcess,
			Path:           key.Path,
			Access:         key.Access,
			Message:        fmt.Sprintf("candidate %s during step %q: %s %s (%s)", verb, key.Step, key.Access, key.Path, strings.Join(meta, ", ")),
			BaselineValue:  "none",
			CandidateValue: fmt.Sprintf("%s %s", key.Access, key.Path),
			Evidence:       evidencePaths(baseline.EventsPath, candidate.EventsPath),
		})
	}

	return findings
}

func formatHostPort(addr string, port int) string {
	if strings.Contains(addr, ":") {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

func sortedMapKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	return keys
}

func summarizeValues(values []string, limit int) string {
	if len(values) <= limit {
		return strings.Join(values, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(values[:limit], ", "), len(values)-limit)
}

func stepPhases(baseline report.Run, candidate report.Run) map[string]string {
	phases := map[string]string{}

	for _, step := range candidate.Steps {
		if strings.TrimSpace(step.Name) == "" || strings.TrimSpace(step.Intent) == "" {
			continue
		}
		phases[step.Name] = step.Intent
	}

	for _, step := range baseline.Steps {
		if strings.TrimSpace(step.Name) == "" || strings.TrimSpace(step.Intent) == "" {
			continue
		}
		if _, ok := phases[step.Name]; ok {
			continue
		}
		phases[step.Name] = step.Intent
	}

	return phases
}

func nextFindingID(existing int) string {
	return fmt.Sprintf("finding-%d", existing+1)
}

func outputChanged(baseline report.Output, candidate report.Output) bool {
	return baseline.TotalBytes != candidate.TotalBytes || baseline.SHA256 != candidate.SHA256
}

func describeOutput(output report.Output) string {
	if !output.Truncated {
		return output.Preview
	}

	return fmt.Sprintf("%s\n[truncated preview: %d total bytes, sha256=%s]", output.Preview, output.TotalBytes, output.SHA256)
}

func evidencePaths(paths ...string) []string {
	filtered := make([]string, 0, len(paths))
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		filtered = append(filtered, path)
	}

	return filtered
}

func signature(run report.Run) string {
	type eventSignature struct {
		Kind    string `json:"kind"`
		Step    string `json:"step,omitempty"`
		Command string `json:"command,omitempty"`
		Count   int    `json:"count"`
	}

	type stepSignature struct {
		Name         string `json:"name"`
		Intent       string `json:"intent"`
		Command      string `json:"command"`
		ExitCode     int    `json:"exit_code"`
		StdoutSHA256 string `json:"stdout_sha256"`
		StdoutBytes  int64  `json:"stdout_total_bytes"`
		StderrSHA256 string `json:"stderr_sha256"`
		StderrBytes  int64  `json:"stderr_total_bytes"`
	}

	type runSignature struct {
		ExitCode int              `json:"exit_code"`
		Steps    []stepSignature  `json:"steps"`
		Events   []eventSignature `json:"events"`
	}

	sig := runSignature{
		ExitCode: run.ExitCode,
	}

	for _, step := range run.Steps {
		sig.Steps = append(sig.Steps, stepSignature{
			Name:         step.Name,
			Intent:       step.Intent,
			Command:      step.Command,
			ExitCode:     step.ExitCode,
			StdoutSHA256: step.Stdout.SHA256,
			StdoutBytes:  step.Stdout.TotalBytes,
			StderrSHA256: step.Stderr.SHA256,
			StderrBytes:  step.Stderr.TotalBytes,
		})
	}

	type eventKey struct {
		Kind    string
		Step    string
		Command string
	}
	eventCounts := make(map[eventKey]int, len(run.Events))
	for _, event := range run.Events {
		switch event.Kind {
		case collector.EventKindNetworkConnect:
			key, _, _, _, ok := normalizeNetworkEvent(event)
			if !ok {
				continue
			}
			// Unique-set presence avoids repeat flakiness from connection pooling and retries.
			eventCounts[eventKey{
				Kind:    event.Kind,
				Step:    key.Step,
				Command: fmt.Sprintf("%s|%d|%s|%s", key.Protocol, key.Port, key.Scope, key.Address),
			}] = 1
		case collector.EventKindFileAccess:
			key, _, ok := normalizeFileEvent(event)
			if !ok {
				continue
			}
			// Unique-set presence avoids repeat flakiness when a path is opened multiple times.
			eventCounts[eventKey{
				Kind:    event.Kind,
				Step:    key.Step,
				Command: fmt.Sprintf("%s|%s|%s", key.Access, key.Path, key.Scope),
			}] = 1
		case collector.EventKindProcessExec:
			key, _ := normalizeExecEvent(event)
			sigCmd := key.Command
			if key.Executable != "" || key.ArgvKey != "" {
				sigCmd = fmt.Sprintf("%s|%s|%s", key.Executable, key.ArgvKey, key.Command)
			}
			eventCounts[eventKey{
				Kind:    event.Kind,
				Step:    key.Step,
				Command: sigCmd,
			}]++
		default:
			eventCounts[eventKey{
				Kind:    event.Kind,
				Step:    event.Step,
				Command: event.Command,
			}]++
		}
	}
	for key, count := range eventCounts {
		sig.Events = append(sig.Events, eventSignature{
			Kind:    key.Kind,
			Step:    key.Step,
			Command: key.Command,
			Count:   count,
		})
	}
	sort.Slice(sig.Events, func(i int, j int) bool {
		if sig.Events[i].Kind != sig.Events[j].Kind {
			return sig.Events[i].Kind < sig.Events[j].Kind
		}
		if sig.Events[i].Step != sig.Events[j].Step {
			return sig.Events[i].Step < sig.Events[j].Step
		}
		return sig.Events[i].Command < sig.Events[j].Command
	})

	data, _ := json.Marshal(sig)
	return string(data)
}
