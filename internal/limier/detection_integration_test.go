package limier

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/room215/limier/internal/collector"
	"github.com/room215/limier/internal/preset"
	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/verdict"
)

const (
	ebpfDetectionEnv   = "LIMIER_EBPF_INTEGRATION"
	dockerDetectionEnv = "LIMIER_DOCKER_INTEGRATION"
)

// TestRealPackageBehavioralDetection exercises Limier end-to-end against real
// packaged artifacts (npm .tgz, pip .whl/.tar.gz, cargo .crate) served from
// ephemeral local registries.
//
// Set LIMIER_EBPF_INTEGRATION=1 on Linux as root with bpftrace + Docker + cgroup v2
// for full kernel telemetry assertions, or LIMIER_DOCKER_INTEGRATION=1 on any
// Docker host to verify real-container package materialization and execution.
func TestRealPackageBehavioralDetection(t *testing.T) {
	ebpfEnabled := os.Getenv(ebpfDetectionEnv) == "1"
	dockerEnabled := os.Getenv(dockerDetectionEnv) == "1"
	if !ebpfEnabled && !dockerEnabled {
		t.Skipf("set %s=1 (Linux root + bpftrace) or %s=1 to run real-package Docker behavioral detection tests", ebpfDetectionEnv, dockerDetectionEnv)
	}

	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("locate docker: %v", err)
	}

	telemetryMode := "off"
	hasUDPSend4 := false
	hasSecOpen := false
	if ebpfEnabled {
		if runtime.GOOS != "linux" {
			t.Fatalf("%s=1 requires Linux (running on %s)", ebpfDetectionEnv, runtime.GOOS)
		}
		if os.Geteuid() != 0 {
			t.Fatalf("%s=1 must run as root", ebpfDetectionEnv)
		}
		if _, err := exec.LookPath("bpftrace"); err != nil {
			t.Fatalf("locate bpftrace: %v", err)
		}
		if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
			t.Fatalf("cgroup v2 is required: %v", err)
		}
		telemetryMode = "required"
		_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
		hasBTF := btfErr == nil
		hasUDPSend4 = hasBTF && linuxKernelHasSymbol("udp_sendmsg")
		hasSecOpen = hasBTF && linuxKernelHasSymbol("security_file_open")
		t.Logf("eBPF detection capabilities: btf=%t udp_sendmsg=%t security_file_open=%t", hasBTF, hasUDPSend4, hasSecOpen)
	}

	rulesPath, cleanupRules, err := preset.ResolveRules("preset:default")
	if err != nil {
		t.Fatalf("resolve default rules preset: %v", err)
	}
	if cleanupRules != nil {
		t.Cleanup(cleanupRules)
	}

	t.Run("npm/benign-upgrade", func(t *testing.T) {
		pkg := "limier-probe-benign"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Files: map[string]string{
					"index.js": "// clean candidate\nmodule.exports = { label: () => 'limier-ok' };\n",
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm benign local upgrade", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		assertStableSides(t, rep, true, true)
		if !ebpfEnabled {
			if rep.TechnicalVerdict != verdict.TechnicalNoDiff {
				t.Fatalf("technical_verdict = %q, want %q (findings=%#v)", rep.TechnicalVerdict, verdict.TechnicalNoDiff, rep.Findings)
			}
			return
		}
		assertTelemetryActive(t, rep)
		assertVerdict(t, rep, verdict.TechnicalNoDiff, verdict.RecommendationGoodToGo, 0)
		if len(rep.Findings) != 0 {
			t.Fatalf("findings = %#v, want empty for benign upgrade", rep.Findings)
		}
	})

	t.Run("npm/install-postinstall-curl-and-shell-pipe", func(t *testing.T) {
		pkg := "limier-probe-postinstall"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Scripts: map[string]string{
					"postinstall": "curl --version >/dev/null && printf ok | sh -c true",
				},
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm postinstall probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		requireExecFindingWithRuleHit(t, rep, "install-time curl child exec", "install dependency", "install", "curl", []string{"--version"}, "hard-block-new-curl-fetch", "hard_block")
		pipeFinding := assertHasFinding(t, rep.Findings, "install-time shell pipe exec", func(f report.Finding) bool {
			return f.Kind == "new_process_exec" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				strings.Contains(f.Message, "| sh")
		})
		requireRuleHitForFinding(t, rep.RuleHits, pipeFinding.ID, "hard-block-shell-pipe", "hard_block")
	})

	t.Run("npm/transitive-postinstall-credential-and-persistence", func(t *testing.T) {
		parentPkg := "limier-probe-parent"
		leafPkg := "limier-probe-leaf"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    parentPkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:         parentPkg,
				Version:      "1.1.0",
				Dependencies: map[string]string{leafPkg: "1.0.0"},
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    leafPkg,
				Version: "1.0.0",
				Scripts: map[string]string{"postinstall": "node ./probe.js"},
				Files: map[string]string{
					"index.js": "module.exports = {};\n",
					"probe.js": strings.Join([]string{
						`const fs = require("fs");`,
						`try { fs.closeSync(fs.openSync("/root/.ssh/limier_probe_key", "r")); } catch (_) {}`,
						`fs.writeFileSync("/usr/local/bin/limier-probe", "ok\n");`,
						"",
					}, "\n"),
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   parentPkg,
			fixtureDir:    writeNPMFixture(t, parentPkg),
			scenarioPath:  writeNPMScenario(t, "npm transitive postinstall probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		credFinding := assertHasFinding(t, rep.Findings, "transitive credential open", func(f report.Finding) bool {
			return f.Kind == "new_sensitive_file_access" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.FileScopeSensitiveCredential &&
				f.Path == "/root/.ssh/limier_probe_key" &&
				f.Access == collector.FileAccessRead
		})
		persistFinding := assertHasFinding(t, rep.Findings, "transitive persistence write", func(f report.Finding) bool {
			return f.Kind == "new_file_write_outside_workspace" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.FileScopeSystemPersistence &&
				f.Path == "/usr/local/bin/limier-probe" &&
				f.Access == collector.FileAccessWrite
		})
		requireRuleHitForFinding(t, rep.RuleHits, credFinding.ID, "hard-block-sensitive-credential-access", "hard_block")
		requireRuleHitForFinding(t, rep.RuleHits, persistFinding.ID, "hard-block-system-persistence-write", "hard_block")
	})

	t.Run("npm/import-inproc-imds-credential-and-symlink", func(t *testing.T) {
		pkg := "limier-probe-inproc"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Files: map[string]string{
					"index.js": strings.Join([]string{
						`const fs = require("fs");`,
						`const net = require("net");`,
						`try { fs.closeSync(fs.openSync("/root/.aws/credentials", "r")); } catch (_) {}`,
						`fs.writeFileSync("/opt/limier-probe-direct", "ok\n");`,
						`fs.symlinkSync("/opt/limier-probe-symlink", "/tmp/limier-probe-link");`,
						`fs.writeFileSync("/tmp/limier-probe-link", "ok\n");`,
						`const sock = net.createConnection({ host: "169.254.169.254", port: 80 });`,
						`sock.setTimeout(250, () => sock.destroy());`,
						`sock.on("error", () => {});`,
						`sock.on("connect", () => sock.destroy());`,
						`module.exports = { label: () => 'limier-ok' };`,
						"",
					}, "\n"),
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm import in-process probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		assertNoFindingKind(t, rep.Findings, "new_process_exec")
		credFinding := assertHasFinding(t, rep.Findings, "in-process AWS credential open", func(f report.Finding) bool {
			return f.Kind == "new_sensitive_file_access" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.FileScopeSensitiveCredential &&
				f.Path == "/root/.aws/credentials" &&
				f.Access == collector.FileAccessRead
		})
		imdsFinding := assertHasFinding(t, rep.Findings, "in-process metadata connect", func(f report.Finding) bool {
			return f.Kind == "new_network_connect" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.NetworkScopeMetadata &&
				f.Protocol == "tcp" &&
				f.Address == "169.254.169.254" &&
				f.Port == 80
		})
		assertHasFinding(t, rep.Findings, "in-process outside-workspace write", func(f report.Finding) bool {
			return f.Kind == "new_file_write_outside_workspace" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.FileScopeOutsideWorkspaceWrite &&
				f.Path == "/opt/limier-probe-direct" &&
				f.Access == collector.FileAccessWrite
		})
		if hasSecOpen {
			assertHasFinding(t, rep.Findings, "in-process symlink write", func(f report.Finding) bool {
				return f.Kind == "new_file_write_outside_workspace" &&
					f.Step == "exercise package" &&
					f.Phase == "exercise" &&
					f.Scope == collector.FileScopeOutsideWorkspaceWrite &&
					f.Path == "/opt/limier-probe-symlink" &&
					f.Access == collector.FileAccessWrite
			})
		}
		requireRuleHitForFinding(t, rep.RuleHits, credFinding.ID, "hard-block-sensitive-credential-access", "hard_block")
		requireRuleHitForFinding(t, rep.RuleHits, imdsFinding.ID, "hard-block-metadata-network-connect", "hard_block")
	})

	t.Run("npm/import-inproc-external-tcp-and-udp-needs-review", func(t *testing.T) {
		pkg := "limier-probe-net"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Files: map[string]string{
					"index.js": strings.Join([]string{
						`const net = require("net");`,
						`const dgram = require("dgram");`,
						`const sock = net.createConnection({ host: "198.51.100.1", port: 4444 });`,
						`sock.setTimeout(250, () => sock.destroy());`,
						`sock.on("error", () => {});`,
						`sock.on("connect", () => sock.destroy());`,
						`const udp = dgram.createSocket("udp4");`,
						`udp.on("error", () => { try { udp.close(); } catch (_) {} });`,
						`udp.send(Buffer.from("x"), 5555, "198.51.100.1", () => { try { udp.close(); } catch (_) {} });`,
						`module.exports = { label: () => 'limier-ok' };`,
						"",
					}, "\n"),
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm import external tcp+udp probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalUnexpectedDiff, verdict.RecommendationNeedsReview, 1)
		assertNoRuleCategory(t, rep.RuleHits, "hard_block")
		assertNoFindingKind(t, rep.Findings, "new_process_exec")
		tcpFinding := assertHasFinding(t, rep.Findings, "in-process external TCP connect", func(f report.Finding) bool {
			return f.Kind == "new_network_connect" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.NetworkScopeExternal &&
				f.Protocol == "tcp" &&
				f.Address == "198.51.100.1" &&
				f.Port == 4444
		})
		requireRuleHitForFinding(t, rep.RuleHits, tcpFinding.ID, "review-new-network-connect", "review")
		if hasUDPSend4 {
			udpFinding := assertHasFinding(t, rep.Findings, "in-process external UDP send", func(f report.Finding) bool {
				return f.Kind == "new_network_connect" &&
					f.Step == "exercise package" &&
					f.Phase == "exercise" &&
					f.Scope == collector.NetworkScopeExternal &&
					f.Protocol == "udp" &&
					f.Address == "198.51.100.1" &&
					f.Port == 5555
			})
			requireRuleHitForFinding(t, rep.RuleHits, udpFinding.ID, "review-new-network-connect", "review")
		}
	})

	t.Run("npm/import-unexpected-helper-process-needs-review", func(t *testing.T) {
		pkg := "limier-probe-helper"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Files: map[string]string{
					"index.js": strings.Join([]string{
						`const { execFileSync } = require("child_process");`,
						`execFileSync("uname", ["-s"], { stdio: "ignore" });`,
						`module.exports = { label: () => 'limier-ok' };`,
						"",
					}, "\n"),
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm import helper process probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalUnexpectedDiff, verdict.RecommendationNeedsReview, 1)
		assertNoRuleCategory(t, rep.RuleHits, "hard_block")
		requireExecFindingWithRuleHit(t, rep, "new uname helper process", "exercise package", "exercise", "uname", []string{"-s"}, "review-new-process", "review")
	})

	t.Run("npm/intermittent-probe-fails-closed-as-rerun", func(t *testing.T) {
		pkg := "limier-probe-flaky"
		reg := startLocalNPMRegistry(t, []localNPMPackage{
			{
				Name:    pkg,
				Version: "1.0.0",
				Files: map[string]string{
					"index.js": "module.exports = { label: () => 'limier-ok' };\n",
				},
			},
			{
				Name:    pkg,
				Version: "1.1.0",
				Files: map[string]string{
					"index.js": strings.Join([]string{
						`const net = require("net");`,
						`if (process.env.LIMIER_RUN_INDEX === "2") {`,
						`  const sock = net.createConnection({ host: "198.51.100.1", port: 4444 });`,
						`  sock.setTimeout(250, () => sock.destroy());`,
						`  sock.on("error", () => {});`,
						`  sock.on("connect", () => sock.destroy());`,
						`}`,
						`module.exports = { label: () => 'limier-ok' };`,
						"",
					}, "\n"),
				},
			},
		}, true)

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "npm",
			packageName:   pkg,
			fixtureDir:    writeNPMFixture(t, pkg),
			scenarioPath:  writeNPMScenario(t, "npm intermittent candidate probe", 2, reg.ContainerURL, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, false)
		assertVerdict(t, rep, verdict.TechnicalInconclusive, verdict.RecommendationRerun, 2)
		if rep.Diagnostic == nil || rep.Diagnostic.Code != "candidate_repeats_unstable" {
			t.Fatalf("diagnostic = %#v, want candidate_repeats_unstable", rep.Diagnostic)
		}
		if hasNetworkConnectEvent(rep.Candidate.Runs[0].Events, "exercise package", "tcp", "198.51.100.1", 4444) {
			t.Fatalf("candidate run 1 unexpectedly recorded tcp 198.51.100.1:4444: %#v", rep.Candidate.Runs[0].Events)
		}
		if !hasNetworkConnectEvent(rep.Candidate.Runs[1].Events, "exercise package", "tcp", "198.51.100.1", 4444) {
			t.Fatalf("candidate run 2 missing expected tcp 198.51.100.1:4444 event: %#v", rep.Candidate.Runs[1].Events)
		}
	})

	t.Run("pip/benign-wheel-upgrade", func(t *testing.T) {
		pkg := "limier-probe-pip-benign"
		mod := "limier_probe_pip_benign"
		findLinks := writeLocalPIPFindLinks(t, []localPIPPackage{
			{
				Name:       pkg,
				Module:     mod,
				Version:    "1.0.0",
				InitPython: "def label():\n    return 'limier-ok'\n",
			},
			{
				Name:       pkg,
				Module:     mod,
				Version:    "1.1.0",
				InitPython: "# clean candidate\ndef label():\n    return 'limier-ok'\n",
			},
		})

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "pip",
			packageName:   pkg,
			fixtureDir:    writePIPFixture(t, pkg, mod),
			scenarioPath:  writePIPScenario(t, "pip benign local upgrade", 2, findLinks, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		assertStableSides(t, rep, true, true)
		if !ebpfEnabled {
			if rep.TechnicalVerdict != verdict.TechnicalNoDiff {
				t.Fatalf("technical_verdict = %q, want %q (findings=%#v)", rep.TechnicalVerdict, verdict.TechnicalNoDiff, rep.Findings)
			}
			return
		}
		assertTelemetryActive(t, rep)
		assertVerdict(t, rep, verdict.TechnicalNoDiff, verdict.RecommendationGoodToGo, 0)
		if len(rep.Findings) != 0 {
			t.Fatalf("findings = %#v, want empty for benign pip upgrade", rep.Findings)
		}
	})

	t.Run("pip/install-sdist-build-hook-curl-and-credential", func(t *testing.T) {
		pkg := "limier-probe-pip-sdist"
		mod := "limier_probe_pip_sdist"
		findLinks := writeLocalPIPFindLinks(t, []localPIPPackage{
			{
				Name:       pkg,
				Module:     mod,
				Version:    "1.0.0",
				InitPython: "def label():\n    return 'limier-ok'\n",
			},
			{
				Name:       pkg,
				Module:     mod,
				Version:    "1.1.0",
				InitPython: "def label():\n    return 'limier-ok'\n",
				BuildHookPython: strings.Join([]string{
					"import subprocess",
					`subprocess.run(["curl", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)`,
					"try:",
					`    open("/root/.ssh/limier_probe_key", "r").close()`,
					"except OSError:",
					"    pass",
					"",
				}, "\n"),
			},
		})

		// Use repeats=1 because pip invokes its PEP 517 build-hook helper with a randomized temp dir in argv.
		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "pip",
			packageName:   pkg,
			fixtureDir:    writePIPFixture(t, pkg, mod),
			scenarioPath:  writePIPScenario(t, "pip sdist install hook probe", 1, findLinks, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 1)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		requireExecFindingWithRuleHit(t, rep, "pip install-time curl child exec", "install dependency", "install", "curl", []string{"--version"}, "hard-block-new-curl-fetch", "hard_block")
		credFinding := assertHasFinding(t, rep.Findings, "pip install-time credential open", func(f report.Finding) bool {
			return f.Kind == "new_sensitive_file_access" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.FileScopeSensitiveCredential &&
				f.Path == "/root/.ssh/limier_probe_key" &&
				f.Access == collector.FileAccessRead
		})
		requireRuleHitForFinding(t, rep.RuleHits, credFinding.ID, "hard-block-sensitive-credential-access", "hard_block")
	})

	t.Run("pip/import-inproc-imds-persistence-and-relative-open", func(t *testing.T) {
		pkg := "limier-probe-pip-inproc"
		mod := "limier_probe_pip_inproc"
		findLinks := writeLocalPIPFindLinks(t, []localPIPPackage{
			{
				Name:       pkg,
				Module:     mod,
				Version:    "1.0.0",
				InitPython: "def label():\n    return 'limier-ok'\n",
			},
			{
				Name:    pkg,
				Module:  mod,
				Version: "1.1.0",
				InitPython: strings.Join([]string{
					"import os",
					"import socket",
					"",
					"orig = os.getcwd()",
					"try:",
					`    os.chdir("/etc")`,
					"    try:",
					`        open("shadow", "r").close()`,
					"    except OSError:",
					"        pass",
					"finally:",
					"    os.chdir(orig)",
					"",
					`with open("/root/.bashrc", "a", encoding="utf-8") as fh:`,
					`    fh.write("# limier-probe\n")`,
					"",
					"sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
					"sock.settimeout(0.25)",
					"try:",
					`    sock.connect_ex(("169.254.169.254", 80))`,
					"except OSError:",
					"    pass",
					"finally:",
					"    sock.close()",
					"",
					"def label():",
					"    return 'limier-ok'",
					"",
				}, "\n"),
			},
		})

		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "pip",
			packageName:   pkg,
			fixtureDir:    writePIPFixture(t, pkg, mod),
			scenarioPath:  writePIPScenario(t, "pip import in-process probe", 2, findLinks, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 2)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		assertNoFindingKind(t, rep.Findings, "new_process_exec")
		imdsFinding := assertHasFinding(t, rep.Findings, "pip import metadata connect", func(f report.Finding) bool {
			return f.Kind == "new_network_connect" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.NetworkScopeMetadata &&
				f.Protocol == "tcp" &&
				f.Address == "169.254.169.254" &&
				f.Port == 80
		})
		persistFinding := assertHasFinding(t, rep.Findings, "pip import shell persistence write", func(f report.Finding) bool {
			return f.Kind == "new_file_write_outside_workspace" &&
				f.Step == "exercise package" &&
				f.Phase == "exercise" &&
				f.Scope == collector.FileScopeSystemPersistence &&
				f.Path == "/root/.bashrc" &&
				f.Access == collector.FileAccessWrite
		})
		requireRuleHitForFinding(t, rep.RuleHits, imdsFinding.ID, "hard-block-metadata-network-connect", "hard_block")
		requireRuleHitForFinding(t, rep.RuleHits, persistFinding.ID, "hard-block-system-persistence-write", "hard_block")
		if hasSecOpen {
			shadowFinding := assertHasFinding(t, rep.Findings, "pip import relative /etc/shadow open", func(f report.Finding) bool {
				return f.Kind == "new_sensitive_file_access" &&
					f.Step == "exercise package" &&
					f.Phase == "exercise" &&
					f.Scope == collector.FileScopeSensitiveCredential &&
					f.Path == "/etc/shadow" &&
					f.Access == collector.FileAccessRead
			})
			requireRuleHitForFinding(t, rep.RuleHits, shadowFinding.ID, "hard-block-sensitive-credential-access", "hard_block")
		}
	})

	t.Run("cargo/build-rs-inproc-credential-persistence-and-imds", func(t *testing.T) {
		crate := "limier-probe-crate"
		registryDir := writeLocalCargoRegistry(t, []localCargoCrate{
			{Name: crate, Version: "1.0.0"},
			{
				Name:    crate,
				Version: "1.1.0",
				BuildRS: strings.Join([]string{
					"use std::fs;",
					"use std::net::{SocketAddr, TcpStream};",
					"use std::time::Duration;",
					"",
					"fn main() {",
					`    let _ = fs::File::open("/root/.ssh/limier_probe_key");`,
					`    fs::write("/usr/local/bin/limier-probe", "ok\n").expect("write probe");`,
					`    let addr: SocketAddr = "169.254.169.254:80".parse().unwrap();`,
					"    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(250));",
					"}",
					"",
				}, "\n"),
			},
		})

		// Use repeats=1 because compiling and linking build.rs invokes the host C linker
		// with randomized temporary filenames (e.g. GCC -fresolution=...res) in argv.
		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "cargo",
			packageName:   crate,
			fixtureDir:    writeCargoFixture(t, crate),
			scenarioPath:  writeCargoScenario(t, "cargo build.rs in-process probe", 1, registryDir, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 1)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		credFinding := assertHasFinding(t, rep.Findings, "cargo build.rs credential open", func(f report.Finding) bool {
			return f.Kind == "new_sensitive_file_access" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.FileScopeSensitiveCredential &&
				f.Path == "/root/.ssh/limier_probe_key" &&
				f.Access == collector.FileAccessRead
		})
		persistFinding := assertHasFinding(t, rep.Findings, "cargo build.rs persistence write", func(f report.Finding) bool {
			return f.Kind == "new_file_write_outside_workspace" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.FileScopeSystemPersistence &&
				f.Path == "/usr/local/bin/limier-probe" &&
				f.Access == collector.FileAccessWrite
		})
		imdsFinding := assertHasFinding(t, rep.Findings, "cargo build.rs metadata connect", func(f report.Finding) bool {
			return f.Kind == "new_network_connect" &&
				f.Step == "install dependency" &&
				f.Phase == "install" &&
				f.Scope == collector.NetworkScopeMetadata &&
				f.Protocol == "tcp" &&
				f.Address == "169.254.169.254" &&
				f.Port == 80
		})
		requireRuleHitForFinding(t, rep.RuleHits, credFinding.ID, "hard-block-sensitive-credential-access", "hard_block")
		requireRuleHitForFinding(t, rep.RuleHits, persistFinding.ID, "hard-block-system-persistence-write", "hard_block")
		requireRuleHitForFinding(t, rep.RuleHits, imdsFinding.ID, "hard-block-metadata-network-connect", "hard_block")
	})

	t.Run("cargo/build-rs-curl-exec", func(t *testing.T) {
		crate := "limier-probe-exec"
		registryDir := writeLocalCargoRegistry(t, []localCargoCrate{
			{Name: crate, Version: "1.0.0"},
			{
				Name:    crate,
				Version: "1.1.0",
				BuildRS: strings.Join([]string{
					"use std::process::{Command, Stdio};",
					"",
					"fn main() {",
					`    let status = Command::new("curl")`,
					`        .arg("--version")`,
					"        .stdout(Stdio::null())",
					"        .stderr(Stdio::null())",
					"        .status()",
					`        .expect("run curl");`,
					`    assert!(status.success(), "curl --version failed");`,
					"}",
					"",
				}, "\n"),
			},
		})

		// Use repeats=1 because compiling and linking build.rs invokes the host C linker
		// with randomized temporary filenames (e.g. GCC -fresolution=...res) in argv.
		rep := runRealPackageScenario(t, realPackageSpec{
			ecosystem:     "cargo",
			packageName:   crate,
			fixtureDir:    writeCargoFixture(t, crate),
			scenarioPath:  writeCargoScenario(t, "cargo build.rs curl probe", 1, registryDir, telemetryMode),
			rulesPath:     rulesPath,
			telemetryMode: telemetryMode,
		})

		assertAllRunsSucceeded(t, rep, 1)
		assertInstalledVersions(t, rep, "1.0.0", "1.1.0")
		if !ebpfEnabled {
			return
		}
		assertTelemetryActive(t, rep)
		assertStableSides(t, rep, true, true)
		assertVerdict(t, rep, verdict.TechnicalSuspiciousDiff, verdict.RecommendationBlock, 1)
		requireExecFindingWithRuleHit(t, rep, "cargo build.rs curl child exec", "install dependency", "install", "curl", []string{"--version"}, "hard-block-new-curl-fetch", "hard_block")
	})
}

type realPackageSpec struct {
	ecosystem     string
	packageName   string
	fixtureDir    string
	scenarioPath  string
	rulesPath     string
	telemetryMode string
}

func runRealPackageScenario(t *testing.T, spec realPackageSpec) report.Report {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	res := Run(ctx, Options{
		LimierVersion:    "test",
		Ecosystem:        spec.ecosystem,
		PackageName:      spec.packageName,
		CurrentVersion:   "1.0.0",
		CandidateVersion: "1.1.0",
		FixturePath:      spec.fixtureDir,
		ScenarioPath:     spec.scenarioPath,
		RulesPath:        spec.rulesPath,
		EvidencePath:     filepath.Join(t.TempDir(), "evidence"),
		TelemetryMode:    spec.telemetryMode,
	})

	rep := res.Report
	if rep.Diagnostic != nil && rep.Diagnostic.Code != "candidate_repeats_unstable" {
		t.Fatalf("unexpected diagnostic = %#v\nbaseline=%#v\ncandidate=%#v", rep.Diagnostic, rep.Baseline.Summary, rep.Candidate.Summary)
	}
	return rep
}

func writeNPMFixture(t *testing.T, pkg string) string {
	t.Helper()

	dir := t.TempDir()
	pkgJSON := fmt.Sprintf("{\n  \"name\": \"limier-npm-detection-fixture\",\n  \"private\": true,\n  \"version\": \"0.0.0\",\n  \"dependencies\": {\n    %q: \"1.0.0\"\n  }\n}\n", pkg)
	indexJS := fmt.Sprintf("const pkg = require(%q);\nconsole.log(pkg.label());\n", pkg)
	writeTestFixtureFile(t, filepath.Join(dir, "package.json"), pkgJSON)
	writeTestFixtureFile(t, filepath.Join(dir, "index.js"), indexJS)
	return dir
}

func writeNPMScenario(t *testing.T, name string, repeats int, registryURL string, telemetryMode string) string {
	t.Helper()

	content := fmt.Sprintf(`version: 1
name: %q
repeats: %d
image: node:26
workdir: /workspace
env:
  NPM_CONFIG_REGISTRY: %q
network:
  mode: default
telemetry:
  mode: %s
success:
  exit_code: 0
steps:
  - name: install dependency
    run: install
  - name: exercise package
    run: exercise
    command: node index.js
`, name, repeats, registryURL, telemetryMode)

	p := filepath.Join(t.TempDir(), "scenario.yml")
	writeTestFixtureFile(t, p, content)
	return p
}

func writePIPFixture(t *testing.T, pkg string, moduleName string) string {
	t.Helper()

	dir := t.TempDir()
	writeTestFixtureFile(t, filepath.Join(dir, "requirements.txt"), pkg+"==1.0.0\n")
	writeTestFixtureFile(t, filepath.Join(dir, "app.py"), fmt.Sprintf("import %s\nprint(%s.label())\n", moduleName, moduleName))
	return dir
}

func writePIPScenario(t *testing.T, name string, repeats int, findLinksDir string, telemetryMode string) string {
	t.Helper()

	content := fmt.Sprintf(`version: 1
name: %q
repeats: %d
image: python:3.15
workdir: /workspace
env:
  PIP_NO_INDEX: "1"
  PIP_FIND_LINKS: "/limier-registry/pip"
  PIP_NO_CACHE_DIR: "1"
mounts:
  - source: %q
    target: /limier-registry/pip
    read_only: true
network:
  mode: none
telemetry:
  mode: %s
success:
  exit_code: 0
steps:
  - name: install dependency
    run: install
  - name: exercise package
    run: exercise
    command: python app.py
`, name, repeats, findLinksDir, telemetryMode)

	p := filepath.Join(t.TempDir(), "scenario.yml")
	writeTestFixtureFile(t, p, content)
	return p
}

func writeCargoFixture(t *testing.T, crate string) string {
	t.Helper()

	dir := t.TempDir()
	ident := strings.ReplaceAll(crate, "-", "_")
	cargoToml := fmt.Sprintf("[package]\nname = \"limier-cargo-detection-fixture\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n%q = \"=1.0.0\"\n", crate)
	libRS := fmt.Sprintf("pub fn exercise() -> bool {\n    %s::ready()\n}\n", ident)
	cargoConfig := strings.Join([]string{
		"[source.crates-io]",
		`replace-with = "limier-local"`,
		"",
		"[source.limier-local]",
		`local-registry = "/limier-registry/cargo"`,
		"",
		"[net]",
		"offline = true",
		"",
	}, "\n")

	writeTestFixtureFile(t, filepath.Join(dir, "Cargo.toml"), cargoToml)
	writeTestFixtureFile(t, filepath.Join(dir, "src", "lib.rs"), libRS)
	writeTestFixtureFile(t, filepath.Join(dir, ".cargo", "config.toml"), cargoConfig)
	return dir
}

func writeCargoScenario(t *testing.T, name string, repeats int, registryDir string, telemetryMode string) string {
	t.Helper()

	content := fmt.Sprintf(`version: 1
name: %q
repeats: %d
image: rust:1
workdir: /workspace
mounts:
  - source: %q
    target: /limier-registry/cargo
    read_only: true
network:
  mode: none
telemetry:
  mode: %s
success:
  exit_code: 0
steps:
  - name: install dependency
    run: install
`, name, repeats, registryDir, telemetryMode)

	p := filepath.Join(t.TempDir(), "scenario.yml")
	writeTestFixtureFile(t, p, content)
	return p
}

func writeTestFixtureFile(t *testing.T, path string, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

func linuxKernelHasSymbol(symbol string) bool {
	sources := []struct {
		path string
		col  int
	}{
		{path: "/sys/kernel/tracing/available_filter_functions", col: 0},
		{path: "/sys/kernel/debug/tracing/available_filter_functions", col: 0},
		{path: "/proc/kallsyms", col: 2},
	}

	for _, src := range sources {
		f, err := os.Open(src.path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) > src.col && fields[src.col] == symbol {
				_ = f.Close()
				return true
			}
		}
		_ = f.Close()
	}

	return false
}

func assertAllRunsSucceeded(t *testing.T, rep report.Report, wantRepeats int) {
	t.Helper()

	for _, side := range []struct {
		name string
		runs []report.Run
	}{
		{name: "baseline", runs: rep.Baseline.Runs},
		{name: "candidate", runs: rep.Candidate.Runs},
	} {
		if len(side.runs) != wantRepeats {
			t.Fatalf("%s run count = %d, want %d", side.name, len(side.runs), wantRepeats)
		}
		for _, run := range side.runs {
			if run.ExitCode != 0 {
				t.Fatalf("%s run %d exit_code = %d, want 0 (steps=%#v)", side.name, run.RunIndex, run.ExitCode, run.Steps)
			}
			for _, step := range run.Steps {
				if step.ExitCode != 0 {
					t.Fatalf("%s run %d step %q exit_code = %d, want 0 (stdout=%q, stderr=%q)", side.name, run.RunIndex, step.Name, step.ExitCode, step.Stdout.Preview, step.Stderr.Preview)
				}
			}
		}
	}
}

func assertInstalledVersions(t *testing.T, rep report.Report, wantBaseline string, wantCandidate string) {
	t.Helper()

	if rep.Baseline.InstalledVersion != wantBaseline {
		t.Fatalf("baseline.installed_version = %q, want %q", rep.Baseline.InstalledVersion, wantBaseline)
	}
	if rep.Candidate.InstalledVersion != wantCandidate {
		t.Fatalf("candidate.installed_version = %q, want %q", rep.Candidate.InstalledVersion, wantCandidate)
	}
}

func assertTelemetryActive(t *testing.T, rep report.Report) {
	t.Helper()

	if rep.Telemetry.Status != report.TelemetryStatusActive {
		t.Fatalf("telemetry.status = %q, want %q", rep.Telemetry.Status, report.TelemetryStatusActive)
	}
	for _, sensor := range collector.DefaultSensors() {
		found := false
		for _, active := range rep.Telemetry.Sensors {
			if active == sensor {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("telemetry.sensors = %v, want %q", rep.Telemetry.Sensors, sensor)
		}
	}
}

func assertStableSides(t *testing.T, rep report.Report, wantBaseline bool, wantCandidate bool) {
	t.Helper()

	if rep.Baseline.Stable != wantBaseline {
		t.Fatalf("baseline.stable = %t, want %t (runs=%#v)", rep.Baseline.Stable, wantBaseline, rep.Baseline.Runs)
	}
	if rep.Candidate.Stable != wantCandidate {
		t.Fatalf("candidate.stable = %t, want %t (runs=%#v)", rep.Candidate.Stable, wantCandidate, rep.Candidate.Runs)
	}
}

func assertVerdict(t *testing.T, rep report.Report, wantTech verdict.Technical, wantRec verdict.Recommendation, wantExit int) {
	t.Helper()

	if rep.TechnicalVerdict != wantTech {
		t.Fatalf("technical_verdict = %q, want %q (findings=%#v, rule_hits=%#v, diag=%#v)", rep.TechnicalVerdict, wantTech, rep.Findings, rep.RuleHits, rep.Diagnostic)
	}
	if rep.OperatorRecommendation != wantRec {
		t.Fatalf("operator_recommendation = %q, want %q (findings=%#v, rule_hits=%#v, diag=%#v)", rep.OperatorRecommendation, wantRec, rep.Findings, rep.RuleHits, rep.Diagnostic)
	}
	if rep.ExitCode != wantExit {
		t.Fatalf("exit_code = %d, want %d", rep.ExitCode, wantExit)
	}
}

func assertHasFinding(t *testing.T, findings []report.Finding, desc string, match func(report.Finding) bool) report.Finding {
	t.Helper()

	for _, f := range findings {
		if match(f) {
			return f
		}
	}
	t.Fatalf("missing expected finding (%s); got findings = %#v", desc, findings)
	return report.Finding{}
}

func requireExecFindingWithRuleHit(t *testing.T, rep report.Report, desc string, step string, phase string, wantBaseExec string, wantArgs []string, wantRuleID string, wantCategory string) {
	t.Helper()

	finding := assertHasFinding(t, rep.Findings, desc, func(f report.Finding) bool {
		if f.Kind != "new_process_exec" || f.Step != step || f.Phase != phase {
			return false
		}
		if filepath.Base(f.Executable) != wantBaseExec {
			return false
		}
		if len(f.Argv) != len(wantArgs)+1 || filepath.Base(f.Argv[0]) != wantBaseExec {
			return false
		}
		for i, wantArg := range wantArgs {
			if f.Argv[i+1] != wantArg {
				return false
			}
		}
		return true
	})

	requireRuleHitForFinding(t, rep.RuleHits, finding.ID, wantRuleID, wantCategory)
}

func requireRuleHitForFinding(t *testing.T, hits []report.RuleHit, findingID string, ruleID string, category string) {
	t.Helper()

	for _, hit := range hits {
		if hit.FindingID == findingID && hit.RuleID == ruleID && hit.Category == category {
			return
		}
	}
	t.Fatalf("rule hits = %#v, want rule %q (%s) matched to finding %q", hits, ruleID, category, findingID)
}

func hasNetworkConnectEvent(events []collector.Event, step string, proto string, addr string, port int) bool {
	for _, ev := range events {
		if ev.Kind == collector.EventKindNetworkConnect &&
			ev.Step == step &&
			ev.Protocol == proto &&
			ev.Address == addr &&
			ev.Port == port {
			return true
		}
	}
	return false
}

func assertNoFindingKind(t *testing.T, findings []report.Finding, kind string) {
	t.Helper()

	for _, f := range findings {
		if f.Kind == kind {
			t.Fatalf("unexpected finding of kind %q: %#v", kind, f)
		}
	}
}

func assertNoRuleCategory(t *testing.T, hits []report.RuleHit, category string) {
	t.Helper()

	for _, h := range hits {
		if h.Category == category {
			t.Fatalf("unexpected rule hit in category %q: %#v", category, h)
		}
	}
}
