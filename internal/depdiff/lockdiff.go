package depdiff

import (
	"fmt"
	"sort"
	"strings"
)

type lockEntry struct {
	Package         string
	Version         string
	Location        string // display-only path/location; excluded from identity so hoisting does not trigger false issues
	Source          string
	Integrity       string
	Registry        bool
	Workspace       bool
	WorkspaceTarget string
	RawReason       string
}

// lockIdentity captures the security-relevant identity of a locked package entry.
// Location is deliberately excluded so hoisting (moving a package between node_modules paths
// with identical Package, Version, Source, Integrity) is recognized as unchanged.
type lockIdentity struct {
	pkg             string
	version         string
	source          string
	integrity       string
	registry        bool
	workspace       bool
	workspaceTarget string
	rawReason       string
}

type parsedLock struct {
	file            string
	status          string
	baseEntries     []lockEntry
	headEntries     []lockEntry
	fileWideIssues  []Issue
	ignoreIntegrity bool // set only when Yarn Berry __metadata.cacheKey changed (accompanied by a file-wide issue)
}

func entryIdentity(ecosystem string, e lockEntry, ignoreIntegrity bool) lockIdentity {
	integrity := e.Integrity
	if ignoreIntegrity {
		integrity = ""
	}
	return lockIdentity{
		pkg:             canonicalPackageKey(ecosystem, e.Package),
		version:         e.Version,
		source:          e.Source,
		integrity:       integrity,
		registry:        e.Registry,
		workspace:       e.Workspace,
		workspaceTarget: e.WorkspaceTarget,
		rawReason:       e.RawReason,
	}
}

// diffParsedLock diffs every entry in a single changed lockfile, returning upgrades,
// issues, removals, and enforcing the post-parse coverage invariant that every head-only
// non-workspace entry must be accounted for by an Upgrade or an Issue.
func diffParsedLock(ecosystem string, lock parsedLock) Result {
	var result Result
	result.Issues = append(result.Issues, lock.fileWideIssues...)

	if lock.status == "A" {
		result.Issues = append(result.Issues, Issue{
			Ecosystem: ecosystem,
			File:      lock.file,
			Message:   fmt.Sprintf("new %s lockfile %s was added; dependencies have no baseline in this lockfile", ecosystem, lock.file),
		})
		return result
	}
	if lock.status == "D" {
		result.Issues = append(result.Issues, Issue{
			Ecosystem: ecosystem,
			File:      lock.file,
			Message:   fmt.Sprintf("%s lockfile %s was deleted; next install will resolve dependencies freshly", ecosystem, lock.file),
		})
		return result
	}

	baseIDs := make(map[lockIdentity]struct{}, len(lock.baseEntries))
	headIDs := make(map[lockIdentity]struct{}, len(lock.headEntries))
	baseAllByPkg := map[string][]lockEntry{}
	for _, e := range lock.baseEntries {
		id := entryIdentity(ecosystem, e, lock.ignoreIntegrity)
		baseIDs[id] = struct{}{}
		baseAllByPkg[id.pkg] = append(baseAllByPkg[id.pkg], e)
	}
	for _, e := range lock.headEntries {
		id := entryIdentity(ecosystem, e, lock.ignoreIntegrity)
		headIDs[id] = struct{}{}
	}

	baseOnlyByPkg := map[string][]lockEntry{}
	headOnlyByPkg := map[string][]lockEntry{}
	var headOnlyAll []lockEntry
	seenBaseOnly := map[lockIdentity]struct{}{}
	seenHeadOnly := map[lockIdentity]struct{}{}

	for _, e := range lock.baseEntries {
		id := entryIdentity(ecosystem, e, lock.ignoreIntegrity)
		if _, exists := headIDs[id]; exists {
			continue
		}
		if _, dup := seenBaseOnly[id]; dup {
			continue
		}
		seenBaseOnly[id] = struct{}{}
		baseOnlyByPkg[id.pkg] = append(baseOnlyByPkg[id.pkg], e)
	}
	for _, e := range lock.headEntries {
		id := entryIdentity(ecosystem, e, lock.ignoreIntegrity)
		if _, exists := baseIDs[id]; exists {
			continue
		}
		if _, dup := seenHeadOnly[id]; dup {
			continue
		}
		seenHeadOnly[id] = struct{}{}
		headOnlyByPkg[id.pkg] = append(headOnlyByPkg[id.pkg], e)
		headOnlyAll = append(headOnlyAll, e)
	}

	pkgs := unionLockPkgKeys(baseOnlyByPkg, headOnlyByPkg)
	allowedWorkspaceIDs := map[lockIdentity]struct{}{}

	for _, canonPkg := range pkgs {
		baseList := baseOnlyByPkg[canonPkg]
		headList := headOnlyByPkg[canonPkg]
		displayName := pickLockDisplayName(headList, baseList, canonPkg)

		if canonPkg == "" {
			for _, h := range headList {
				reason := h.RawReason
				if reason == "" {
					reason = "unparseable lockfile entry"
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					File:      lock.file,
					Message:   fmt.Sprintf("%s lockfile %s: %s", ecosystem, lock.file, reason),
				})
			}
			continue
		}

		// Collect all base versions & workspace targets for this package (including unchanged entries).
		baseRegVersionsAll := map[string]struct{}{}
		baseWorkspaceTargets := map[string]struct{}{}
		baseHadNonWorkspace := false
		for _, b := range baseAllByPkg[canonPkg] {
			if b.Workspace {
				baseWorkspaceTargets[b.WorkspaceTarget] = struct{}{}
			} else {
				baseHadNonWorkspace = true
				if b.Registry && b.Version != "" {
					baseRegVersionsAll[b.Version] = struct{}{}
				}
			}
		}

		var headReg []lockEntry
		var baseReg []lockEntry
		var headBad []lockEntry
		var baseBad []lockEntry
		var headWS []lockEntry
		var baseWS []lockEntry

		for _, b := range baseList {
			switch {
			case b.Workspace:
				baseWS = append(baseWS, b)
			case b.Registry && b.RawReason == "":
				baseReg = append(baseReg, b)
			default:
				baseBad = append(baseBad, b)
			}
		}
		for _, h := range headList {
			switch {
			case h.Workspace:
				headWS = append(headWS, h)
			case h.Registry && h.RawReason == "":
				headReg = append(headReg, h)
			default:
				headBad = append(headBad, h)
			}
		}

		// 1. Handle workspace member changes (B6 + workspace target check).
		for _, h := range headWS {
			id := entryIdentity(ecosystem, h, lock.ignoreIntegrity)
			if baseHadNonWorkspace && len(baseWorkspaceTargets) == 0 {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("%s package %s switched from registry/external to workspace (%s) in %s", ecosystem, displayName, h.WorkspaceTarget, lock.file),
				})
				continue
			}
			if _, sameTarget := baseWorkspaceTargets[h.WorkspaceTarget]; sameTarget {
				// Existing workspace member bumped version with unchanged target: allowed.
				allowedWorkspaceIDs[id] = struct{}{}
				continue
			}
			if len(baseWorkspaceTargets) > 0 {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("%s workspace package %s changed target to %q in %s", ecosystem, displayName, h.WorkspaceTarget, lock.file),
				})
			} else {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("added %s workspace package %s (%s) in %s", ecosystem, displayName, h.WorkspaceTarget, lock.file),
				})
			}
		}

		// 2. Flag every non-registry / invalid / unparseable head entry directly (C1, C2c, M4).
		for _, h := range headBad {
			reason := h.RawReason
			if reason == "" {
				reason = "non-registry or unverified lockfile entry"
			}
			locSuffix := ""
			if h.Location != "" {
				locSuffix = fmt.Sprintf(" at %s", h.Location)
			}
			result.Issues = append(result.Issues, Issue{
				Ecosystem: ecosystem,
				Package:   displayName,
				File:      lock.file,
				Message:   fmt.Sprintf("%s package %s%s in %s: %s", ecosystem, displayName, locSuffix, lock.file, reason),
			})
		}

		// 3. Check for same-version source or integrity tampering (C1), including conflicting
		// source/integrity values for the same version across multiple locations in head.
		// Yarn Berry builtin compat patches (Source containing "#builtin<compat/") legitimately
		// coexist alongside the plain npm: block for the same version with a distinct checksum,
		// so group head fingerprints by (version, builtinSlot).
		tamperedVersions := map[string]struct{}{}
		type headSlotKey struct {
			version     string
			builtinSlot string
		}
		type sourceFingerprint struct {
			source    string
			integrity string
		}
		headVerFingerprint := map[headSlotKey]sourceFingerprint{}
		for _, h := range headReg {
			if _, sameVerInBase := baseRegVersionsAll[h.Version]; sameVerInBase {
				tamperedVersions[h.Version] = struct{}{}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("%s package %s@%s in %s changed source or integrity without changing version", ecosystem, displayName, h.Version, lock.file),
				})
				continue
			}
			builtinSlot := ""
			if idx := strings.Index(h.Source, "#builtin<compat/"); idx >= 0 {
				builtinSlot = h.Source[idx:]
			}
			slot := headSlotKey{version: h.Version, builtinSlot: builtinSlot}
			fp := sourceFingerprint{source: h.Source, integrity: h.Integrity}
			if lock.ignoreIntegrity {
				fp.integrity = ""
			}
			if prev, exists := headVerFingerprint[slot]; exists && prev != fp {
				tamperedVersions[h.Version] = struct{}{}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("%s package %s@%s in %s has conflicting source or integrity values", ecosystem, displayName, h.Version, lock.file),
				})
			} else {
				headVerFingerprint[slot] = fp
			}
		}

		// 4. Compute clean registry version transitions.
		removedSet := map[string]struct{}{}
		addedSet := map[string]struct{}{}
		for _, b := range baseReg {
			if _, tampered := tamperedVersions[b.Version]; tampered {
				continue
			}
			removedSet[b.Version] = struct{}{}
		}
		for _, h := range headReg {
			if _, tampered := tamperedVersions[h.Version]; tampered {
				continue
			}
			addedSet[h.Version] = struct{}{}
		}
		removedVers := sortedKeys(removedSet)
		addedVers := sortedKeys(addedSet)

		// Switching from non-registry/workspace to registry has no verified registry baseline.
		if len(removedVers) == 0 && len(addedVers) > 0 && (len(baseBad) > 0 || len(baseWS) > 0) {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: ecosystem,
				Package:   displayName,
				File:      lock.file,
				Message:   fmt.Sprintf("%s package %s switched from non-registry/workspace source to %s in %s", ecosystem, displayName, strings.Join(addedVers, ", "), lock.file),
			})
			continue
		}

		switch {
		case len(removedVers) == 1 && len(addedVers) == 1:
			cur, cand := removedVers[0], addedVers[0]
			result.Upgrades = append(result.Upgrades, Upgrade{
				Ecosystem:        ecosystem,
				Package:          displayName,
				CurrentVersion:   cur,
				CandidateVersion: cand,
				SourceFiles:      []string{lock.file},
			})
			if cmp, ok := compareVersion(ecosystem, cand, cur); ok && cmp < 0 {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: ecosystem,
					Package:   displayName,
					File:      lock.file,
					Message:   fmt.Sprintf("%s dependency %s downgraded from %s to %s in %s", ecosystem, displayName, cur, cand, lock.file),
				})
			}
		case len(removedVers) == 0 && len(addedVers) > 0:
			// Added-only package inside existing lockfile: always an Issue (C2b, B7).
			result.Issues = append(result.Issues, Issue{
				Ecosystem: ecosystem,
				Package:   displayName,
				File:      lock.file,
				Message:   fmt.Sprintf("added %s dependency %s (%s) in %s has no baseline version to compare", ecosystem, displayName, strings.Join(addedVers, ", "), lock.file),
			})
		case len(removedVers) > 0 && len(addedVers) == 0:
			// Only record Removal when no bad head entry replaced it.
			if len(headBad) == 0 && len(headWS) == 0 {
				for _, v := range removedVers {
					result.Removals = append(result.Removals, Removal{
						Ecosystem: ecosystem,
						Package:   displayName,
						Version:   v,
						File:      lock.file,
					})
				}
			}
		case len(removedVers) > 0 && len(addedVers) > 0:
			result.Issues = append(result.Issues, Issue{
				Ecosystem: ecosystem,
				Package:   displayName,
				File:      lock.file,
				Message:   fmt.Sprintf("ambiguous multi-version %s change for %s in %s (%s -> %s)", ecosystem, displayName, lock.file, strings.Join(removedVers, ", "), strings.Join(addedVers, ", ")),
			})
		}
	}

	// 5. Post-parse coverage invariant (B5 + hoisting check):
	// Every head-only entry not identically in base (and not an allowed unchanged-target workspace bump)
	// MUST be covered by a recorded Upgrade candidate or an Issue.
	enforceLockfileCoverageInvariant(ecosystem, lock, headOnlyAll, allowedWorkspaceIDs, &result)
	return result
}

func enforceLockfileCoverageInvariant(ecosystem string, lock parsedLock, headOnly []lockEntry, allowedWorkspaceIDs map[lockIdentity]struct{}, result *Result) {
	type upgradeKey struct {
		pkg  string
		cand string
	}
	coveredUpgrades := map[upgradeKey]struct{}{}
	for _, u := range result.Upgrades {
		if u.Ecosystem != ecosystem {
			continue
		}
		coveredUpgrades[upgradeKey{
			pkg:  canonicalPackageKey(ecosystem, u.Package),
			cand: u.CandidateVersion,
		}] = struct{}{}
	}

	hasFileWideIssue := false
	coveredIssuePkgs := map[string]struct{}{}
	for _, issue := range result.Issues {
		if issue.File != lock.file {
			continue
		}
		if issue.Package == "" {
			hasFileWideIssue = true
		} else {
			coveredIssuePkgs[canonicalPackageKey(ecosystem, issue.Package)] = struct{}{}
		}
	}

	for _, h := range headOnly {
		id := entryIdentity(ecosystem, h, lock.ignoreIntegrity)
		if _, ok := allowedWorkspaceIDs[id]; ok {
			continue
		}
		if h.Registry && h.RawReason == "" {
			if _, ok := coveredUpgrades[upgradeKey{pkg: id.pkg, cand: h.Version}]; ok {
				continue
			}
		}
		if hasFileWideIssue {
			continue
		}
		if _, ok := coveredIssuePkgs[id.pkg]; ok {
			continue
		}
		result.Issues = append(result.Issues, Issue{
			Ecosystem: ecosystem,
			Package:   h.Package,
			File:      lock.file,
			Message:   fmt.Sprintf("unaccounted %s lockfile entry %s@%s in %s", ecosystem, h.Package, h.Version, lock.file),
		})
	}
}

func unionLockPkgKeys(a map[string][]lockEntry, b map[string][]lockEntry) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func pickLockDisplayName(headList []lockEntry, baseList []lockEntry, fallback string) string {
	for _, e := range headList {
		if strings.TrimSpace(e.Package) != "" {
			return e.Package
		}
	}
	for _, e := range baseList {
		if strings.TrimSpace(e.Package) != "" {
			return e.Package
		}
	}
	return fallback
}
