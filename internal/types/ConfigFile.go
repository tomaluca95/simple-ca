package types

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
)

type ConfigFileType struct {
	LogLevel      string          `yaml:"log_level"`
	DataDirectory string          `yaml:"data_directory"`
	HttpServer    *HttpServerType `yaml:"http_server"`
	// CertificateAuthorities maps a CA id to its configuration. A CA with a
	// parent is an intermediate signed by that parent.
	CertificateAuthorities map[string]CertificateAuthorityType `yaml:"certificate_authorities"`
}

// caIdPattern is what a CA id may look like: it names a directory and a path
// segment of the API.
var caIdPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

// logLevelsByName are the values log_level accepts. An empty value is info.
var logLevelsByName = map[string]slog.Level{
	"":      slog.LevelInfo,
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

// ParseLogLevel maps the config log_level value to a slog level.
func ParseLogLevel(logLevel string) (slog.Level, error) {
	if level, known := logLevelsByName[strings.TrimSpace(logLevel)]; known {
		return level, nil
	}
	return slog.LevelInfo, fmt.Errorf("%w: log_level %q is not one of debug, info, warn, error", ErrInvalidConfig, logLevel)
}

// Validate returns nil, or one joined error per problem found in the whole
// configuration, so a broken config is reported at once instead of failing CA
// by CA while loading.
func (configFile ConfigFileType) Validate() error {
	allProblems := []error{}
	if _, err := ParseLogLevel(configFile.LogLevel); err != nil {
		allProblems = append(allProblems, err)
	}
	if strings.TrimSpace(configFile.DataDirectory) == "" {
		allProblems = append(allProblems, fmt.Errorf("%w: data_directory must be set", ErrInvalidConfig))
	}
	if configFile.HttpServer != nil {
		allProblems = append(allProblems, configFile.HttpServer.Validate()...)
	}
	if len(configFile.CertificateAuthorities) == 0 {
		allProblems = append(allProblems, fmt.Errorf("%w: certificate_authorities must name at least one CA", ErrInvalidConfig))
	}
	for _, caId := range sortedKeys(configFile.CertificateAuthorities) {
		caConfig := configFile.CertificateAuthorities[caId]
		if !caIdPattern.MatchString(caId) {
			allProblems = append(allProblems, fmt.Errorf("%w: %w: CA id %q must match %s", ErrInvalidConfig, ErrInvalidCaId, caId, caIdPattern))
		}
		for _, problem := range caConfig.Validate() {
			allProblems = append(allProblems, fmt.Errorf("CA %q: %w", caId, problem))
		}
	}
	allProblems = append(allProblems, configFile.validateHierarchy()...)
	return errors.Join(allProblems...)
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// validateHierarchy checks the relations between CAs: every parent exists, the
// parent links form a forest (no cycle), each path_len leaves room for the CAs
// configured below it and is smaller than its parent's, and no CA outlives the
// CA that signs it.
func (configFile ConfigFileType) validateHierarchy() []error {
	problems := []error{}
	cas := configFile.CertificateAuthorities
	for _, caId := range sortedKeys(cas) {
		problems = append(problems, configFile.parentProblems(caId)...)
	}
	for _, caId := range sortedKeys(cas) {
		if _, err := configFile.Ancestors(caId); err != nil {
			problems = append(problems, err)
		}
	}
	if len(problems) > 0 {
		return problems
	}
	for _, caId := range sortedKeys(cas) {
		problems = append(problems, configFile.depthProblems(caId)...)
	}
	return problems
}

// parentProblems checks caId against its parent: the parent exists, outlives it, starts no
// later when both declare a start, and has a larger path_len.
func (configFile ConfigFileType) parentProblems(caId string) []error {
	cas := configFile.CertificateAuthorities
	parentId := cas[caId].Parent
	if parentId == "" {
		return nil
	}
	parent, exists := cas[parentId]
	if !exists {
		return []error{fmt.Errorf("%w: CA %q: parent %q is not configured", ErrInvalidConfig, caId, parentId)}
	}
	problems := []error{}
	if cas[caId].Validity.NotAfter.After(parent.Validity.NotAfter) {
		problems = append(problems, fmt.Errorf("%w: CA %q: validity.not_after is after the not_after of its parent %q", ErrInvalidConfig, caId, parentId))
	}
	if !parent.Validity.NotBefore.IsZero() && cas[caId].Validity.NotBefore.Before(parent.Validity.NotBefore) {
		problems = append(problems, fmt.Errorf("%w: CA %q: validity.not_before is before the not_before of its parent %q", ErrInvalidConfig, caId, parentId))
	}
	if parent.PathLen != nil && cas[caId].PathLen != nil && *cas[caId].PathLen >= *parent.PathLen {
		problems = append(problems, fmt.Errorf("%w: CA %q: path_len %d must be smaller than the path_len %d of its parent %q", ErrInvalidConfig, caId, *cas[caId].PathLen, *parent.PathLen, parentId))
	}
	return problems
}

// depthProblems: a CA at distance d below an ancestor with path_len p needs d <= p, since the
// ancestor's pathLenConstraint counts the CA certificates that may follow it.
func (configFile ConfigFileType) depthProblems(caId string) []error {
	problems := []error{}
	ancestors, _ := configFile.Ancestors(caId)
	for distance, ancestorId := range ancestors {
		pathLen := configFile.CertificateAuthorities[ancestorId].PathLen
		if pathLen != nil && distance+1 > *pathLen {
			problems = append(problems, fmt.Errorf("%w: CA %q is %d CA certificate(s) below %q, whose path_len is %d", ErrInvalidConfig, caId, distance+1, ancestorId, *pathLen))
		}
	}
	return problems
}

// Ancestors returns the ids of the CAs above caId, nearest first, ending with
// its root. A root has none. It fails on an unknown parent or a cycle.
func (configFile ConfigFileType) Ancestors(caId string) ([]string, error) {
	ancestors := []string{}
	seen := map[string]bool{caId: true}
	current := caId
	for {
		caConfig, exists := configFile.CertificateAuthorities[current]
		if !exists {
			return nil, fmt.Errorf("%w: CA %q is not configured", ErrInvalidConfig, current)
		}
		if caConfig.Parent == "" {
			return ancestors, nil
		}
		if seen[caConfig.Parent] {
			return nil, fmt.Errorf("%w: CA %q: the parent chain loops back to %q", ErrInvalidConfig, caId, caConfig.Parent)
		}
		seen[caConfig.Parent] = true
		ancestors = append(ancestors, caConfig.Parent)
		current = caConfig.Parent
	}
}

// CaIdsParentsFirst returns every CA id ordered so that a parent comes before
// its children, roots first, ids sorted within the same depth. It assumes a
// configuration that passed Validate.
func (configFile ConfigFileType) CaIdsParentsFirst() []string {
	caIds := sortedKeys(configFile.CertificateAuthorities)
	depth := map[string]int{}
	for _, caId := range caIds {
		ancestors, _ := configFile.Ancestors(caId)
		depth[caId] = len(ancestors)
	}
	slices.SortStableFunc(caIds, func(a, b string) int { return depth[a] - depth[b] })
	return caIds
}
