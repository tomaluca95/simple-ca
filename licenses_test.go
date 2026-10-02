package main

import (
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var thirdPartyModule = regexp.MustCompile(`(?m)^Module:\s+(\S+)$`)

// releaseTargets are the GOOS/GOARCH pairs the release workflow builds, the same list
// scripts/third-party-licenses.sh reads.
var releaseTargets = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"}

// TestThirdPartyLicensesListsTheLinkedModules keeps THIRD_PARTY_LICENSES in step with go.mod
// without needing go-licenses: every module the binary links on a release target must have a
// section, and no section may name a module no target links (test-only modules included). The
// full regeneration and the license allowlist are checked by scripts/third-party-licenses.sh --check.
func TestThirdPartyLicensesListsTheLinkedModules(t *testing.T) {
	content, err := os.ReadFile("THIRD_PARTY_LICENSES")
	if err != nil {
		t.Fatalf("read THIRD_PARTY_LICENSES: %v", err)
	}
	listed := map[string]bool{}
	for _, match := range thirdPartyModule.FindAllStringSubmatch(string(content), -1) {
		listed[match[1]] = true
	}

	linked := map[string]bool{}
	for _, target := range releaseTargets {
		goos, goarch, _ := strings.Cut(target, "/")
		command := exec.Command("go", "list", "-deps", "-f",
			"{{if and .Module (not .Module.Main)}}{{.Module.Path}}@{{.Module.Version}}{{end}}", ".")
		command.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := command.Output()
		if err != nil {
			t.Fatalf("go list -deps for %s: %v", target, err)
		}
		for _, line := range strings.Fields(string(out)) {
			linked[line] = true
		}
	}

	var missing, extra []string
	for module := range linked {
		if !listed[module] {
			missing = append(missing, module)
		}
	}
	for module := range listed {
		if !linked[module] {
			extra = append(extra, module)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("THIRD_PARTY_LICENSES is stale (run scripts/third-party-licenses.sh): missing %v, not linked %v", missing, extra)
	}
}

func TestThirdPartyLicensesScriptBuildsTheReleaseTargets(t *testing.T) {
	script, err := os.ReadFile("scripts/third-party-licenses.sh")
	if err != nil {
		t.Fatal(err)
	}
	want := `readonly targets="` + strings.Join(releaseTargets, " ") + `"`
	if !strings.Contains(string(script), want) {
		t.Fatalf("scripts/third-party-licenses.sh does not declare %s", want)
	}
}
