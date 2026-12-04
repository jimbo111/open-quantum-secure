package output

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// CycloneDX 1.7 CBOM structures
// https://cyclonedx.org/docs/1.7/json/

type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
}

type cdxMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     *cdxTools `json:"tools,omitempty"`
	// Component describes the scanned target. Its bom-ref is the root of the
	// dependency graph, so every dependencies[].ref resolves.
	Component  *cdxComponent `json:"component,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

type cdxComponent struct {
	Type             string          `json:"type"`
	BOMRef           string          `json:"bom-ref"`
	Name             string          `json:"name"`
	Version          string          `json:"version,omitempty"`
	PURL             string          `json:"purl,omitempty"`
	CryptoProperties *cdxCryptoProps `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence    `json:"evidence,omitempty"`
	Properties       []cdxProperty   `json:"properties,omitempty"`
}

type cdxCryptoProps struct {
	AssetType                       string                         `json:"assetType"`
	AlgorithmProperties             *cdxAlgorithmProps             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *cdxCertificateProps           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *cdxRelatedCryptoMaterialProps `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *cdxProtocolProps              `json:"protocolProperties,omitempty"`
	OID                             string                         `json:"oid,omitempty"`
}

type cdxAlgorithmProps struct {
	Primitive              string   `json:"primitive,omitempty"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	Mode                   string   `json:"mode,omitempty"`
	ExecutionEnvironment   string   `json:"executionEnvironment,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
	// Pointers so that 0 (quantum-vulnerable) is emitted rather than omitted.
	ClassicalSecurityLevel   *int `json:"classicalSecurityLevel,omitempty"`
	NistQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel,omitempty"`
	// algorithmFamily: CycloneDX 1.7 reportedly adds algorithmFamily and
	// ellipticCurve (backed by the Cryptography Registry) to
	// algorithmProperties, which uses additionalProperties:false. That could
	// not be confirmed against bom-1.7.schema.json (unreachable from the
	// build sandbox), so the family stays in component.properties[] as
	// `oqs:algorithmFamily` — see buildAlgorithmComponent.
	// TODO: emit algorithmFamily/ellipticCurve once the schema is vendored.
}

type cdxProtocolProps struct {
	Type         string           `json:"type,omitempty"`
	Version      string           `json:"version,omitempty"`
	CipherSuites []cdxCipherSuite `json:"cipherSuites,omitempty"`
}

type cdxCipherSuite struct {
	Name        string   `json:"name,omitempty"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type cdxCertificateProps struct {
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type cdxRelatedCryptoMaterialProps struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences,omitempty"`
}

// cdxOccurrence is one evidence.occurrences[] entry. CycloneDX defines
// "offset" as a byte offset into the file, so the column is deliberately not
// emitted there.
type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	// Provides lists the crypto assets a library implements (CycloneDX 1.6+).
	Provides []string `json:"provides,omitempty"`
}

// WriteCBOM writes findings in CycloneDX 1.7 CBOM format.
//
// The serialNumber is a random UUIDv4, so every generated BOM is unique as
// the CycloneDX spec asks. When SOURCE_DATE_EPOCH is set (reproducible
// builds) the timestamp is fixed to that instant and the serialNumber is
// derived from a hash of the whole canonical BOM, target included.
func WriteCBOM(w io.Writer, result ScanResult) error {
	bom := buildCBOM(result)
	if epoch, ok := sourceDateEpoch(); ok {
		bom.Metadata.Timestamp = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
		canonical, err := json.Marshal(bom)
		if err != nil {
			return err
		}
		bom.SerialNumber = serialFromContent(canonical)
	} else {
		serial, err := randomSerial()
		if err != nil {
			return err
		}
		bom.SerialNumber = serial
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

// buildCBOM assembles the BOM without a serialNumber.
func buildCBOM(result ScanResult) cdxBOM {
	root := rootComponent(result.Target)
	components, deps := buildCBOMGraph(result, result.ImpactResult, root.BOMRef)

	// Build metadata properties
	var metaProps []cdxProperty
	metaProps = append(metaProps, cdxProperty{Name: "oqs:scanTarget", Value: result.Target})
	metaProps = append(metaProps, cdxProperty{Name: "oqs:enginesUsed", Value: strings.Join(result.Engines, ",")})
	metaProps = append(metaProps, cdxProperty{Name: "oqs:findingCount", Value: fmt.Sprintf("%d", result.Summary.TotalFindings)})

	if result.QRS != nil {
		metaProps = append(metaProps, cdxProperty{Name: "oqs:quantumReadinessScore", Value: fmt.Sprintf("%d", result.QRS.Score)})
		metaProps = append(metaProps, cdxProperty{Name: "oqs:quantumReadinessGrade", Value: result.QRS.Grade})
	}

	metaProps = append(metaProps, cdxProperty{Name: "oqs:quantumVulnerableCount", Value: fmt.Sprintf("%d", result.Summary.QuantumVulnerable)})
	metaProps = append(metaProps, cdxProperty{Name: "oqs:deprecatedCount", Value: fmt.Sprintf("%d", result.Summary.Deprecated)})

	if result.Summary.TotalFindings > 0 {
		safeCount := 0
		for _, f := range result.Findings {
			if f.QuantumRisk == findings.QRSafe || f.QuantumRisk == findings.QRResistant {
				safeCount++
			}
		}
		pct := float64(safeCount) / float64(result.Summary.TotalFindings) * 100
		metaProps = append(metaProps, cdxProperty{Name: "oqs:pqcSafePercent", Value: fmt.Sprintf("%.1f", pct)})
	}

	// Impact metadata: aggregate counts across all impact zones.
	if result.ImpactResult != nil && len(result.ImpactResult.ImpactZones) > 0 {
		criticalMigrations := 0
		significantMigrations := 0
		protocolsAffected := 0
		for _, z := range result.ImpactResult.ImpactZones {
			switch z.BlastRadiusGrade {
			case "Critical":
				criticalMigrations++
			case "Significant":
				significantMigrations++
			}
			protocolsAffected += len(z.ViolatedProtocols)
		}
		metaProps = append(metaProps,
			cdxProperty{Name: "oqs:impact:criticalMigrations", Value: fmt.Sprintf("%d", criticalMigrations)},
			cdxProperty{Name: "oqs:impact:significantMigrations", Value: fmt.Sprintf("%d", significantMigrations)},
			cdxProperty{Name: "oqs:impact:protocolsAffected", Value: fmt.Sprintf("%d", protocolsAffected)},
		)
	}

	metaProps = append(metaProps, agilityMetaProperties(result.Agility)...)

	return cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.7",
		Version:     1,
		Metadata: cdxMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: &cdxTools{
				Components: []cdxToolComponent{
					{
						Type:        "application",
						Name:        "oqs-scanner",
						Version:     result.Version,
						Description: "Cryptographic Bill of Materials scanner for PQC readiness",
					},
				},
			},
			Component:  &root,
			Properties: metaProps,
		},
		Components:   components,
		Dependencies: deps,
	}
}

// rootComponent describes the scan target as metadata.component. The bom-ref
// is a stable hash of the target so repeated scans of one target agree.
func rootComponent(target string) cdxComponent {
	name := target
	if base := filepath.Base(target); target != "" && base != "." && base != string(filepath.Separator) {
		name = base
	}
	if name == "" {
		name = "scan-target"
	}
	return cdxComponent{
		Type:   "application",
		BOMRef: generateBOMRef("app", target),
		Name:   name,
	}
}

// buildCBOMComponents converts findings into CycloneDX components.
// impactResult is optional; when provided, per-algorithm impact properties are added.
func buildCBOMComponents(result ScanResult, impactResult *impact.Result) []cdxComponent {
	comps, _ := buildCBOMGraph(result, impactResult, rootComponent(result.Target).BOMRef)
	return comps
}

// algGroup collects every finding of one algorithm (name, key size, mode,
// curve) into a single component.
type algGroup struct {
	finding     findings.UnifiedFinding
	occurrences []cdxOccurrence
	sources     []string
	zone        *impact.ImpactZone
	files       map[string]struct{}
}

// depGroup collects every finding of one library at one version.
type depGroup struct {
	name        string
	finding     findings.UnifiedFinding
	occurrences []cdxOccurrence
	files       map[string]struct{}
}

// buildCBOMGraph converts findings into CycloneDX components and the
// dependency graph rooted at rootRef.
// Algorithm findings become cryptographic-asset components.
// Dependency findings become library components, keyed by library+version.
func buildCBOMGraph(result ScanResult, impactResult *impact.Result, rootRef string) ([]cdxComponent, []cdxDependency) {
	// Index impact zones by FindingKey for O(1) lookup.
	var impactIndex map[string]*impact.ImpactZone
	if impactResult != nil && len(impactResult.ImpactZones) > 0 {
		impactIndex = make(map[string]*impact.ImpactZone, len(impactResult.ImpactZones))
		for i := range impactResult.ImpactZones {
			z := &impactResult.ImpactZones[i]
			impactIndex[z.FindingKey] = z
		}
	}

	algGroups := make(map[string]*algGroup)
	var algOrder []string
	depGroups := make(map[string]*depGroup)
	var depOrder []string

	for _, f := range result.Findings {
		if f.Algorithm != nil && f.Algorithm.Name != "" {
			key := algorithmGroupKey(f)
			g, ok := algGroups[key]
			if !ok {
				g = &algGroup{finding: f, files: map[string]struct{}{}}
				algGroups[key] = g
				algOrder = append(algOrder, key)
			}
			g.occurrences = append(g.occurrences, occurrenceFor(f, result.Target))
			g.files[f.Location.File] = struct{}{}
			if f.SourceEngine != "" && !containsStr(g.sources, f.SourceEngine) {
				g.sources = append(g.sources, f.SourceEngine)
			}
			for _, ce := range f.CorroboratedBy {
				if !containsStr(g.sources, ce) {
					g.sources = append(g.sources, ce)
				}
			}
			// Keep the impact zone with the largest blast radius across the
			// whole group, not just the first finding's.
			if impactIndex != nil {
				if z := impactIndex[f.DedupeKey()]; z != nil && (g.zone == nil || z.BlastRadiusScore > g.zone.BlastRadiusScore) {
					g.zone = z
				}
			}
		} else if f.Dependency != nil {
			name := libraryName(f)
			key := name + "\x00" + f.Dependency.Version
			g, ok := depGroups[key]
			if !ok {
				g = &depGroup{name: name, finding: f, files: map[string]struct{}{}}
				depGroups[key] = g
				depOrder = append(depOrder, key)
			}
			g.occurrences = append(g.occurrences, occurrenceFor(f, result.Target))
			g.files[f.Location.File] = struct{}{}
		}
	}

	components := make([]cdxComponent, 0, len(algOrder)+len(depOrder))
	algRefsByFile := map[string][]string{}
	for _, key := range algOrder {
		g := algGroups[key]
		comp := buildAlgorithmComponent(g.finding, normalizeOccurrences(g.occurrences), g.sources, g.zone)
		components = append(components, comp)
		for file := range g.files {
			algRefsByFile[file] = append(algRefsByFile[file], comp.BOMRef)
		}
	}
	components = append(components, buildEndpointAssets(result.Findings)...)

	var libRefs []string
	var libDeps []cdxDependency
	for _, key := range depOrder {
		g := depGroups[key]
		comp := buildDependencyComponent(g.finding, g.name)
		comp.Evidence = &cdxEvidence{Occurrences: normalizeOccurrences(g.occurrences)}
		components = append(components, comp)
		libRefs = append(libRefs, comp.BOMRef)

		var provides []string
		for file := range g.files {
			for _, ref := range algRefsByFile[file] {
				if !containsStr(provides, ref) {
					provides = append(provides, ref)
				}
			}
		}
		if len(provides) > 0 {
			sort.Strings(provides)
			libDeps = append(libDeps, cdxDependency{Ref: comp.BOMRef, Provides: provides})
		}
	}

	if len(libRefs) == 0 {
		return components, nil
	}
	sort.Strings(libRefs)
	sort.Slice(libDeps, func(i, j int) bool { return libDeps[i].Ref < libDeps[j].Ref })
	deps := append([]cdxDependency{{Ref: rootRef, DependsOn: libRefs}}, libDeps...)
	return components, deps
}

// libraryName returns the component name of a dependency finding, falling
// back to the raw identifier when the engine left Library empty.
func libraryName(f findings.UnifiedFinding) string {
	if f.Dependency != nil && f.Dependency.Library != "" {
		return f.Dependency.Library
	}
	if f.RawIdentifier != "" {
		return f.RawIdentifier
	}
	return "unknown-library"
}

// networkEngines produce findings about live endpoints or traffic, not about
// code running in memory on the scanned host.
var networkEngines = map[string]bool{
	"tls-probe":    true,
	"ssh-probe":    true,
	"zeek-log":     true,
	"suricata-log": true,
	"ct-lookup":    true,
}

// isNetworkFinding reports whether f describes a network endpoint rather
// than source code or a binary.
func isNetworkFinding(f findings.UnifiedFinding) bool {
	if networkEngines[f.SourceEngine] {
		return true
	}
	_, _, ok := splitSyntheticPath(f.Location.File)
	return ok
}

// splitSyntheticPath splits the pseudo paths network engines use, such as
// "(tls-probe)/host:443#kex", into the endpoint ("host:443") and the
// fragment ("kex"). ok is false for ordinary file paths.
func splitSyntheticPath(p string) (endpoint, fragment string, ok bool) {
	if !strings.HasPrefix(p, "(") {
		return "", "", false
	}
	i := strings.Index(p, ")/")
	if i < 0 {
		return "", "", false
	}
	rest := p[i+2:]
	if j := strings.Index(rest, "#"); j >= 0 {
		return rest[:j], rest[j+1:], true
	}
	return rest, "", true
}

// occurrenceFor builds the evidence occurrence of a finding. Synthetic
// network paths become the bare endpoint, with the "#kex"-style fragment in
// additionalContext.
func occurrenceFor(f findings.UnifiedFinding, target string) cdxOccurrence {
	if endpoint, frag, ok := splitSyntheticPath(f.Location.File); ok {
		return cdxOccurrence{Location: endpoint, Line: f.Location.Line, AdditionalContext: frag}
	}
	loc := relativePath(f.Location.File, target)
	if f.Location.InnerPath != "" {
		loc += "!" + f.Location.InnerPath
	}
	return cdxOccurrence{Location: loc, Line: f.Location.Line}
}

// normalizeOccurrences sorts occurrences and removes exact duplicates.
func normalizeOccurrences(occ []cdxOccurrence) []cdxOccurrence {
	sort.SliceStable(occ, func(i, j int) bool {
		a, b := occ[i], occ[j]
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.AdditionalContext < b.AdditionalContext
	})
	out := occ[:0]
	for i, o := range occ {
		if i > 0 && o == occ[i-1] {
			continue
		}
		out = append(out, o)
	}
	return out
}

// buildAlgorithmComponent creates a CycloneDX cryptographic-asset component from a finding.
// zone is optional; when non-nil, oqs:impact:* properties are added to the component.
func buildAlgorithmComponent(f findings.UnifiedFinding, occurrences []cdxOccurrence, sources []string, zone *impact.ImpactZone) cdxComponent {
	alg := f.Algorithm
	bomRef := algorithmBOMRef(alg)

	cryptoProps := &cdxCryptoProps{AssetType: "algorithm"}
	if strings.EqualFold(alg.Primitive, "protocol") {
		// Protocol findings (TLSv1.0 in a config, a TLS library in a
		// binary) are protocol assets, not algorithms.
		cryptoProps.AssetType = "protocol"
		cryptoProps.ProtocolProperties = &cdxProtocolProps{
			Type:    protocolType(alg.Name),
			Version: protocolVersion(alg.Name),
		}
	} else {
		algProps := &cdxAlgorithmProps{
			Primitive: cdxAlgorithmPrimitive(alg),
		}
		// The algorithm runs in ordinary process memory only for source and
		// binary findings. For a remote endpoint or observed traffic the
		// execution environment is unknown, and the field is optional.
		if !isNetworkFinding(f) {
			algProps.ExecutionEnvironment = "software-plain-ram"
		}
		if ps := pqcParameterSet(alg.Name); ps != "" {
			algProps.ParameterSetIdentifier = ps
		} else if alg.KeySize > 0 {
			algProps.ParameterSetIdentifier = fmt.Sprintf("%d", alg.KeySize)
		}
		if alg.Mode != "" {
			algProps.Mode = mapToCDXMode(alg.Mode)
		}
		if alg.Curve != "" {
			algProps.Curve = alg.Curve
		}
		algProps.CryptoFunctions = cryptoFunctionsFor(algProps.Primitive)
		algProps.NistQuantumSecurityLevel, algProps.ClassicalSecurityLevel = securityLevels(alg)
		cryptoProps.AlgorithmProperties = algProps
		cryptoProps.OID = algorithmOID(alg)
	}

	// Build OQS custom properties.
	// algorithmFamily lives here (not in algorithmProperties) because CycloneDX
	// 1.7's algorithmProperties schema uses additionalProperties:false.
	var props []cdxProperty
	if family := extractFamily(alg.Name); family != "" {
		props = append(props, cdxProperty{Name: "oqs:algorithmFamily", Value: family})
	}
	props = append(props, cdxProperty{Name: "oqs:confidence", Value: string(f.Confidence)})
	props = append(props, cdxProperty{Name: "oqs:source", Value: strings.Join(sources, "+")})
	props = append(props, cdxProperty{Name: "oqs:reachable", Value: string(f.Reachable)})

	// Conditional annotations shared with SARIF. See pkg/output/annotations.go.
	emitFindingAnnotations(f, func(a findingAnnotation) {
		props = append(props, cdxPropertyFromAnnotation(a))
	})

	// CBOM-specific annotations: artifactType + detectionMethod, sourceType
	// (config-scanner OR tls-probe), DataFlow* — not emitted by the shared
	// helper because SARIF either omits them or surfaces them via different
	// SARIF mechanisms (codeFlows for DataFlowPath).
	if f.Location.ArtifactType != "" {
		props = append(props, cdxProperty{Name: "oqs:artifactType", Value: f.Location.ArtifactType})
		if f.SourceEngine == "tls-probe" {
			props = append(props, cdxProperty{Name: "oqs:detectionMethod", Value: "network-probe"})
		} else {
			props = append(props, cdxProperty{Name: "oqs:detectionMethod", Value: "binary-analysis"})
		}
	}
	if f.SourceEngine == "config-scanner" {
		props = append(props, cdxProperty{Name: "oqs:sourceType", Value: "config"})
	}
	if f.SourceEngine == "tls-probe" {
		props = append(props, cdxProperty{Name: "oqs:sourceType", Value: "tls-endpoint"})
	}

	if len(f.DataFlowPath) > 0 {
		dfpJSON, err := json.Marshal(f.DataFlowPath)
		if err == nil {
			props = append(props, cdxProperty{Name: "oqs:dataFlowPath", Value: string(dfpJSON)})
		}
		props = append(props, cdxProperty{
			Name:  "oqs:dataFlowEntry",
			Value: fmt.Sprintf("%s:%d", f.DataFlowPath[0].File, f.DataFlowPath[0].Line),
		})
	}

	// Add impact properties when an ImpactZone is available for this finding.
	if zone != nil {
		props = append(props,
			cdxProperty{Name: "oqs:impact:blastRadiusScore", Value: fmt.Sprintf("%d", zone.BlastRadiusScore)},
			cdxProperty{Name: "oqs:impact:blastRadiusGrade", Value: zone.BlastRadiusGrade},
			cdxProperty{Name: "oqs:impact:forwardHopCount", Value: fmt.Sprintf("%d", zone.ForwardHopCount)},
			cdxProperty{Name: "oqs:impact:brokenConstraints", Value: fmt.Sprintf("%d", len(zone.BrokenConstraints))},
			cdxProperty{Name: "oqs:impact:violatedProtocols", Value: fmt.Sprintf("%d", len(zone.ViolatedProtocols))},
			cdxProperty{Name: "oqs:impact:sizeRatio", Value: fmt.Sprintf("%.2f", zone.SizeRatio)},
		)
		if zone.ToAlgorithm != "" {
			props = append(props, cdxProperty{Name: "oqs:impact:migrationTarget", Value: zone.ToAlgorithm})
		}
	}

	return cdxComponent{
		Type:             "cryptographic-asset",
		BOMRef:           bomRef,
		Name:             buildComponentName(alg),
		CryptoProperties: cryptoProps,
		Evidence: &cdxEvidence{
			Occurrences: occurrences,
		},
		Properties: props,
	}
}

// buildDependencyComponent creates a CycloneDX component for a library
// dependency. name is the resolved library name (see libraryName).
//
// Per CycloneDX 1.7 §cryptoProperties, assetType is restricted to the enum
// {algorithm, certificate, protocol, related-crypto-material}. A dependency
// is a library — not a cryptographic asset — so we emit it as
// component.type "library" (a top-level component-type enum value) and omit
// cryptoProperties entirely. The library's relationship to crypto algorithms
// is preserved via the dependency graph ("provides") and the
// "oqs:source"/"oqs:policyVerdict"/etc. component-level properties below.
func buildDependencyComponent(f findings.UnifiedFinding, name string) cdxComponent {
	version := f.Dependency.Version
	bomRef := generateBOMRef("lib", name, version)

	var props []cdxProperty
	props = append(props, cdxProperty{Name: "oqs:confidence", Value: string(f.Confidence)})
	props = append(props, cdxProperty{Name: "oqs:source", Value: f.SourceEngine})
	props = append(props, cdxProperty{Name: "oqs:reachable", Value: string(f.Reachable)})
	if f.QuantumRisk != "" {
		props = append(props, cdxProperty{Name: "oqs:policyVerdict", Value: string(f.QuantumRisk)})
	}
	if f.Severity != "" {
		props = append(props, cdxProperty{Name: "oqs:severity", Value: string(f.Severity)})
	}
	if f.Recommendation != "" {
		props = append(props, cdxProperty{Name: "oqs:recommendation", Value: f.Recommendation})
	}
	if f.HNDLRisk != "" {
		props = append(props, cdxProperty{Name: "oqs:hndlRisk", Value: f.HNDLRisk})
	}
	if f.MigrationEffort != "" {
		props = append(props, cdxProperty{Name: "oqs:migrationEffort", Value: f.MigrationEffort})
	}
	if f.SourceEngine == "config-scanner" {
		props = append(props, cdxProperty{Name: "oqs:sourceType", Value: "config"})
	}
	if f.AlgorithmSource != "" {
		props = append(props, cdxProperty{Name: "oqs:algorithmSource", Value: f.AlgorithmSource})
	}
	// PQC readiness of the library at this version (crypto-agility).
	if f.Dependency.PQCReady != "" {
		props = append(props, cdxProperty{Name: "oqs:pqcReady", Value: f.Dependency.PQCReady})
		if f.Dependency.PQCMinVersion != "" {
			props = append(props, cdxProperty{Name: "oqs:pqcMinVersion", Value: f.Dependency.PQCMinVersion})
		}
		if f.Dependency.PQCNote != "" {
			props = append(props, cdxProperty{Name: "oqs:pqcNote", Value: f.Dependency.PQCNote})
		}
	}

	return cdxComponent{
		Type:       "library",
		BOMRef:     bomRef,
		Name:       name,
		Version:    version,
		PURL:       packageURL(f.Location.File, f.Dependency.Library, version),
		Properties: props,
	}
}

// packageURL returns a purl for a library when its ecosystem can be told
// from the manifest file it was found in, or "" otherwise.
func packageURL(manifest, name, version string) string {
	if name == "" {
		return ""
	}
	base := strings.ToLower(filepath.Base(manifest))
	var typ string
	switch {
	case base == "go.mod" || base == "go.sum":
		typ = "golang"
	case base == "package.json" || base == "package-lock.json" || base == "yarn.lock" || base == "pnpm-lock.yaml" || base == "npm-shrinkwrap.json":
		typ = "npm"
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"),
		base == "pyproject.toml", base == "pipfile", base == "pipfile.lock", base == "poetry.lock", base == "setup.py", base == "setup.cfg":
		typ = "pypi"
		name = strings.ToLower(name)
	case base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts":
		group, artifact, ok := strings.Cut(name, ":")
		if !ok || group == "" || artifact == "" {
			return ""
		}
		typ, name = "maven", group+"/"+artifact
	case base == "cargo.toml" || base == "cargo.lock":
		typ = "cargo"
	case base == "gemfile" || base == "gemfile.lock":
		typ = "gem"
	case base == "composer.json" || base == "composer.lock":
		typ = "composer"
	case strings.HasSuffix(base, ".csproj") || base == "packages.config" || base == "packages.lock.json":
		typ = "nuget"
	default:
		return ""
	}
	if strings.ContainsAny(name, " \t?#") {
		return ""
	}
	if typ == "npm" && strings.HasPrefix(name, "@") {
		name = "%40" + name[1:]
	}
	purl := "pkg:" + typ + "/" + name
	if version != "" {
		purl += "@" + version
	}
	return purl
}

// buildComponentName creates a canonical component name.
// E.g., "AES-256-GCM", "RSA-2048", "SHA-256", "ECDSA-P-384"
func buildComponentName(alg *findings.Algorithm) string {
	name := alg.Name
	// If the name already contains key size and mode info, use as-is
	if alg.KeySize > 0 && !strings.Contains(name, fmt.Sprintf("%d", alg.KeySize)) {
		name = fmt.Sprintf("%s-%d", name, alg.KeySize)
	}
	if alg.Mode != "" && !strings.Contains(strings.ToUpper(name), strings.ToUpper(alg.Mode)) {
		name = fmt.Sprintf("%s-%s", name, alg.Mode)
	}
	if alg.Curve != "" && !strings.Contains(strings.ToUpper(name), strings.ToUpper(alg.Curve)) {
		name = fmt.Sprintf("%s-%s", name, alg.Curve)
	}
	return name
}

// algorithmGroupKey creates a grouping key for merging occurrences of the same algorithm.
func algorithmGroupKey(f findings.UnifiedFinding) string {
	if f.Algorithm == nil {
		return ""
	}
	a := f.Algorithm
	key := fmt.Sprintf("%s|%d|%s|%s", a.Name, a.KeySize, a.Mode, a.Curve)
	if quantum.IsKeyDeterminedSignature(a.Name, a.Primitive) {
		key += "|" + keyDeterminedSignatureTag
	}
	return key
}

// cdxAlgorithmPrimitive maps an algorithm to the CycloneDX primitive enum,
// refining the coarse engine label "symmetric" from the name and mode:
// AEAD constructions become "ae" and stream ciphers "stream-cipher".
func cdxAlgorithmPrimitive(alg *findings.Algorithm) string {
	p := strings.ToLower(alg.Primitive)
	if p == "symmetric" || p == "block-cipher" || p == "stream-cipher" {
		name := strings.ToUpper(alg.Name)
		mode := strings.ToUpper(alg.Mode)
		for _, m := range []string{"GCM", "CCM", "POLY1305", "OCB", "SIV"} {
			if mode == m || strings.Contains(name, m) {
				return "ae"
			}
		}
		if p == "symmetric" {
			for _, s := range []string{"CHACHA", "RC4", "ARC4", "ARCFOUR", "SALSA20"} {
				if strings.Contains(name, s) {
					return "stream-cipher"
				}
			}
		}
	}
	return mapToCDXPrimitive(p)
}

// mapToCDXPrimitive maps our primitive names to the CycloneDX 1.7
// algorithmProperties.primitive enum. The schema strictly enforces the enum
// (additionalProperties: false → unrecognised values fail validation), so
// any value we don't recognise falls back to "unknown".
//
// CycloneDX 1.7 enum (per bom-1.7.schema.json):
//
//	drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf,
//	key-agree, kem, ae, combiner, key-wrap, other, unknown.
func mapToCDXPrimitive(primitive string) string {
	switch strings.ToLower(primitive) {
	case "symmetric", "block-cipher":
		return "block-cipher"
	case "stream-cipher":
		return "stream-cipher"
	case "ae", "aead":
		return "ae"
	case "asymmetric", "pke", "public-key":
		return "pke"
	case "signature", "sign", "digital-signature":
		return "signature"
	case "hash", "digest":
		return "hash"
	case "mac", "hmac":
		return "mac"
	case "kdf", "key-derivation":
		return "kdf"
	case "key-exchange", "key-agree", "keyexchange", "kex":
		return "key-agree"
	case "kem", "key-encapsulation":
		return "kem"
	case "xof":
		return "xof"
	case "rng", "random", "prng", "csprng", "drbg":
		// CycloneDX 1.7 has a dedicated "drbg" primitive; older mappings used
		// "other" but drbg is the schema-correct value for deterministic RNGs.
		return "drbg"
	case "key-wrap", "kw":
		return "key-wrap"
	case "combiner":
		return "combiner"
	case "protocol", "config-directive":
		// Known, but not an algorithm primitive. Protocol findings become
		// protocol assets where possible; anything left is "other".
		return "other"
	case "":
		return "unknown"
	default:
		return "unknown"
	}
}

// cdxModeEnum is the CycloneDX 1.7 algorithmProperties.mode enum. Anything
// outside this set fails schema validation, so unrecognised modes coming
// from an engine fall back to "other".
var cdxModeEnum = map[string]struct{}{
	"cbc":     {},
	"ecb":     {},
	"ccm":     {},
	"gcm":     {},
	"cfb":     {},
	"ofb":     {},
	"ctr":     {},
	"other":   {},
	"unknown": {},
}

// mapToCDXMode normalises a mode-of-operation string to the CycloneDX 1.7
// algorithmProperties.mode enum. Unknown values map to "other".
func mapToCDXMode(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if _, ok := cdxModeEnum[m]; ok {
		return m
	}
	return "other"
}

// extractFamily returns the algorithm family from a full algorithm name.
func extractFamily(name string) string {
	families := []string{
		"ML-KEM", "ML-DSA", "SLH-DSA", "XMSS", "LMS",
		"AES", "ChaCha20", "Camellia", "ARIA", "SEED", "LEA", "Ascon",
		"RSA", "ECDSA", "ECDH", "EdDSA", "Ed25519", "Ed448", "X25519", "X448",
		"SHA-3", "SHA-2", "SHA-1", "BLAKE2", "BLAKE3",
		"HMAC", "HKDF", "PBKDF2", "Argon2", "scrypt", "bcrypt",
		"DES", "3DES", "MD5",
	}
	upper := strings.ToUpper(name)
	for _, f := range families {
		if strings.HasPrefix(upper, strings.ToUpper(f)) {
			return f
		}
	}
	// Fallback: first part before '-'
	parts := strings.SplitN(name, "-", 2)
	return parts[0]
}

// sourceDateEpoch returns the SOURCE_DATE_EPOCH value when it is set to a
// valid Unix timestamp (https://reproducible-builds.org/specs/source-date-epoch/).
func sourceDateEpoch() (int64, bool) {
	v := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH"))
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// randomSerial returns a random RFC 4122 version 4 URN:UUID.
func randomSerial() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate CBOM serial number: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return formatUUID(b[:]), nil
}

// serialFromContent derives a deterministic URN:UUID (version 5 layout) from
// the canonical BOM bytes. Used only in SOURCE_DATE_EPOCH mode.
func serialFromContent(content []byte) string {
	sum := sha256.Sum256(content)
	sum[6] = (sum[6] & 0x0f) | 0x50 // version 5
	sum[8] = (sum[8] & 0x3f) | 0x80 // variant 10xx
	return formatUUID(sum[:16])
}

func formatUUID(b []byte) string {
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// generateBOMRef creates a stable bom-ref identifier from a prefix and the
// identifying fields. Fields are NUL-separated so ("AB","C") and ("A","BC")
// cannot collide.
func generateBOMRef(prefix string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(prefix))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	sum := h.Sum(nil)
	return fmt.Sprintf("%s-%x", prefix, sum[:8])
}

// relativePath returns filePath relative to base, using forward slashes.
// When base is the file itself (single-file target) the file's base name is
// returned instead of ".".
func relativePath(filePath, base string) string {
	if rel, err := filepath.Rel(base, filePath); err == nil {
		if rel == "." {
			return filepath.Base(filePath)
		}
		return filepath.ToSlash(rel)
	}
	return filePath
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// agilityMetaProperties renders the crypto-agility report as BOM metadata
// properties in the "oqs:agility:" namespace: the overall score and grade,
// one property per dimension (its 0-100 sub-score, or "not-assessed") with a
// ":summary" companion, and the recommended actions in order.
func agilityMetaProperties(a *quantum.AgilityReport) []cdxProperty {
	if a == nil {
		return nil
	}
	var props []cdxProperty
	if a.Assessed && a.Score != nil {
		props = append(props,
			cdxProperty{Name: "oqs:agility:score", Value: fmt.Sprintf("%d", *a.Score)},
			cdxProperty{Name: "oqs:agility:grade", Value: a.Grade},
		)
	} else {
		props = append(props, cdxProperty{Name: "oqs:agility:score", Value: "not-assessed"})
	}
	for _, d := range a.Dimensions {
		value, detail := "not-assessed", d.Reason
		if d.Assessed && d.Score != nil {
			value, detail = fmt.Sprintf("%d", *d.Score), d.Summary
		}
		props = append(props, cdxProperty{Name: "oqs:agility:" + d.ID, Value: value})
		if detail != "" {
			props = append(props, cdxProperty{Name: "oqs:agility:" + d.ID + ":summary", Value: detail})
		}
	}
	for i, act := range a.Actions {
		props = append(props, cdxProperty{Name: fmt.Sprintf("oqs:agility:action:%d", i+1), Value: act.Action})
	}
	props = append(props, cdxProperty{Name: "oqs:agility:method", Value: a.Method})
	return props
}
