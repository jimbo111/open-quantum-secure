package orchestrator

import "time"

// EngineMetrics records timing and results for a single engine execution.
type EngineMetrics struct {
	Name     string        `json:"name"`
	Duration time.Duration `json:"duration"`
	Findings int           `json:"findings"`
	Error    string        `json:"error,omitempty"`
	// TimedOut is true when the engine was cancelled for exceeding its own
	// time budget (ScanOptions.EngineTimeout).
	TimedOut bool `json:"timedOut,omitempty"`
}

// ScanMetrics collects timing data for the entire scan pipeline.
type ScanMetrics struct {
	TotalDuration   time.Duration   `json:"totalDuration"`
	Engines         []EngineMetrics `json:"engines"`
	NormalizeDur    time.Duration   `json:"normalizeDuration"`
	DedupeDur       time.Duration   `json:"dedupeDuration"`
	ClassifyDur     time.Duration   `json:"classifyDuration"`
	EnrichDur       time.Duration   `json:"enrichDuration,omitempty"`
	ImpactDur       time.Duration   `json:"impactDuration,omitempty"`
	SuppressedCount int             `json:"suppressedCount,omitempty"`
	// SuppressedByIgnoreFile and SuppressedInline break SuppressedCount down
	// by source: the repository's .oqs-ignore file versus inline oqs:ignore
	// directives.
	SuppressedByIgnoreFile int `json:"suppressedByIgnoreFile,omitempty"`
	SuppressedInline       int `json:"suppressedInline,omitempty"`
	// Partial is true when at least one engine timed out: the findings are
	// real but the inventory is incomplete. TimedOutEngines names them.
	Partial         bool     `json:"partial,omitempty"`
	TimedOutEngines []string `json:"timedOutEngines,omitempty"`
}
