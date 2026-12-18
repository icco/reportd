// Package reporting parses Reporting API v1 payloads and ships them to BigQuery.
package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"cloud.google.com/go/bigquery"
	"cloud.google.com/go/civil"
)

// CSPReport is a Content-Security-Policy violation.
type CSPReport struct {
	Type string        `json:"type"`
	URL  string        `json:"url"`
	Body CSPReportBody `json:"body"`
}

// CSPReportBody is the body of a CSPReport.
type CSPReportBody struct {
	DocumentURI        string `json:"document_uri,omitempty"`
	Referrer           string `json:"referrer,omitempty"`
	BlockedURI         string `json:"blocked_uri,omitempty"`
	ViolatedDirective  string `json:"violated_directive,omitempty"`
	EffectiveDirective string `json:"effective_directive,omitempty"`
	OriginalPolicy     string `json:"original_policy,omitempty"`
	SourceFile         string `json:"source_file,omitempty"`
	LineNumber         int32  `json:"line_number,omitempty"`
	ColumnNumber       int32  `json:"column_number,omitempty"`
	ScriptSample       string `json:"script_sample,omitempty"`
}

// DeprecationReport signals use of a deprecated browser API.
type DeprecationReport struct {
	Type string                `json:"type"`
	URL  string                `json:"url"`
	Body DeprecationReportBody `json:"body"`
}

// DeprecationReportBody re-declares the legacy CSPReportBody fields so
// existing BigQuery columns keep type-checking; new fields are nullable.
type DeprecationReportBody struct {
	// Legacy fields kept for BigQuery column compatibility.
	DocumentURI        string `json:"document_uri,omitempty"`
	Referrer           string `json:"referrer,omitempty"`
	BlockedURI         string `json:"blocked_uri,omitempty"`
	ViolatedDirective  string `json:"violated_directive,omitempty"`
	EffectiveDirective string `json:"effective_directive,omitempty"`
	OriginalPolicy     string `json:"original_policy,omitempty"`
	SourceFile         string `json:"source_file,omitempty"`
	LineNumber         int32  `json:"line_number,omitempty"`
	ColumnNumber       int32  `json:"column_number,omitempty"`
	ScriptSample       string `json:"script_sample,omitempty"`

	// Populated manually in ParseReport via a sibling decode (json:"-").
	ID                 bigquery.NullString `json:"-"`
	AnticipatedRemoval bigquery.NullString `json:"-"`
	Message            bigquery.NullString `json:"-"`
}

// PermissionsPolicyReport signals a Permissions-Policy violation.
type PermissionsPolicyReport struct {
	Type string                      `json:"type"`
	URL  string                      `json:"url"`
	Body PermissionsPolicyReportBody `json:"body"`
}

// PermissionsPolicyReportBody is the body of a PermissionsPolicyReport.
type PermissionsPolicyReportBody struct {
	FeatureID    string `json:"featureId,omitempty"`
	SourceFile   string `json:"sourceFile,omitempty"`
	LineNumber   int32  `json:"lineNumber,omitempty"`
	ColumnNumber int32  `json:"columnNumber,omitempty"`
	Disposition  string `json:"disposition,omitempty"`
	Message      string `json:"message,omitempty"`
}

// InterventionReport signals that the browser blocked content for
// performance or UX reasons.
type InterventionReport struct {
	Type string                 `json:"type"`
	URL  string                 `json:"url"`
	Body InterventionReportBody `json:"body"`
}

// InterventionReportBody is the body of an InterventionReport.
type InterventionReportBody struct {
	ID           string `json:"id,omitempty"`
	Message      string `json:"message,omitempty"`
	SourceFile   string `json:"sourceFile,omitempty"`
	LineNumber   int32  `json:"lineNumber,omitempty"`
	ColumnNumber int32  `json:"columnNumber,omitempty"`
}

// CrashReport signals a tab crash (OOM or unresponsive page).
type CrashReport struct {
	Type string          `json:"type"`
	URL  string          `json:"url"`
	Body CrashReportBody `json:"body"`
}

// CrashReportBody is the body of a CrashReport.
type CrashReportBody struct {
	Reason string `json:"reason,omitempty"`
	Stack  string `json:"stack,omitempty"`
}

// COEPReport signals a Cross-Origin-Embedder-Policy violation.
type COEPReport struct {
	Type string         `json:"type"`
	URL  string         `json:"url"`
	Body COEPReportBody `json:"body"`
}

// COEPReportBody is the body of a COEPReport.
type COEPReportBody struct {
	Type        string `json:"type,omitempty"`
	BlockedURL  string `json:"blockedURL,omitempty"`
	Destination string `json:"destination,omitempty"`
	Disposition string `json:"disposition,omitempty"`
}

// COOPReport signals a Cross-Origin-Opener-Policy violation.
type COOPReport struct {
	Type string         `json:"type"`
	URL  string         `json:"url"`
	Body COOPReportBody `json:"body"`
}

// COOPReportBody is the body of a COOPReport.
type COOPReportBody struct {
	Type                string `json:"type,omitempty"`
	Property            string `json:"property,omitempty"`
	EffectivePolicy     string `json:"effectivePolicy,omitempty"`
	NextResponseURL     string `json:"nextResponseURL,omitempty"`
	PreviousResponseURL string `json:"previousResponseURL,omitempty"`
}

// DocumentPolicyReport signals a Document-Policy violation.
type DocumentPolicyReport struct {
	Type string                   `json:"type"`
	URL  string                   `json:"url"`
	Body DocumentPolicyReportBody `json:"body"`
}

// DocumentPolicyReportBody is the body of a DocumentPolicyReport.
type DocumentPolicyReportBody struct {
	FeatureID    string `json:"featureId,omitempty"`
	SourceFile   string `json:"sourceFile,omitempty"`
	LineNumber   int32  `json:"lineNumber,omitempty"`
	ColumnNumber int32  `json:"columnNumber,omitempty"`
	Disposition  string `json:"disposition,omitempty"`
	Message      string `json:"message,omitempty"`
}

// SecurityReport is the parsed envelope returned by ParseReport. Exactly
// one typed pointer is populated; unknown types fall through with only
// RawJSON set.
type SecurityReport struct {
	Deprecation       *DeprecationReport       `bigquery:",nullable"`
	CSP               *CSPReport               `bigquery:",nullable"`
	PermissionsPolicy *PermissionsPolicyReport `bigquery:",nullable"`
	Intervention      *InterventionReport      `bigquery:",nullable"`
	Crash             *CrashReport             `bigquery:",nullable"`
	COEP              *COEPReport              `bigquery:",nullable"`
	COOP              *COOPReport              `bigquery:",nullable"`
	DocumentPolicy    *DocumentPolicyReport    `bigquery:",nullable"`

	ReportType bigquery.NullString

	// RawJSON is the original request body, kept for forward-compatibility
	// with unknown report types. Excluded from BigQuery (typed columns
	// above) but stored in the SQL layer.
	RawJSON string `bigquery:"-"`

	Time bigquery.NullDateTime

	Service bigquery.NullString
}

// ParseReport decodes a Reporting API v1 payload into a SecurityReport.
// The "type" field selects which typed pointer is populated; unknown
// types are preserved in RawJSON.
func ParseReport(data, srv string) (*SecurityReport, error) {
	sr := &SecurityReport{
		Time:    bigquery.NullDateTime{DateTime: civil.DateTimeOf(time.Now()), Valid: true},
		Service: bigquery.NullString{StringVal: srv, Valid: true},
	}

	tmp := struct {
		Type string `json:"type"`
	}{}

	if err := json.Unmarshal([]byte(data), &tmp); err != nil {
		return nil, err
	}

	sr.ReportType = bigquery.NullString{StringVal: tmp.Type, Valid: true}
	sr.RawJSON = data

	switch tmp.Type {
	case "csp-violation":
		if err := json.Unmarshal([]byte(data), &sr.CSP); err != nil {
			return nil, err
		}
		if err := fillCSPFromReportingBody(data, &sr.CSP.Body); err != nil {
			return nil, err
		}
	case "deprecation":
		if err := json.Unmarshal([]byte(data), &sr.Deprecation); err != nil {
			return nil, err
		}
		// Populate NullString fields that json:"-" skips.
		var depJSON struct {
			Body struct {
				ID                 string `json:"id"`
				AnticipatedRemoval string `json:"anticipated_removal"`
				Message            string `json:"message"`
			} `json:"body"`
		}
		if err := json.Unmarshal([]byte(data), &depJSON); err == nil {
			sr.Deprecation.Body.ID = bigquery.NullString{StringVal: depJSON.Body.ID, Valid: depJSON.Body.ID != ""}
			sr.Deprecation.Body.AnticipatedRemoval = bigquery.NullString{StringVal: depJSON.Body.AnticipatedRemoval, Valid: depJSON.Body.AnticipatedRemoval != ""}
			sr.Deprecation.Body.Message = bigquery.NullString{StringVal: depJSON.Body.Message, Valid: depJSON.Body.Message != ""}
		}
	case "permissions-policy-violation":
		if err := json.Unmarshal([]byte(data), &sr.PermissionsPolicy); err != nil {
			return nil, err
		}
	case "intervention":
		if err := json.Unmarshal([]byte(data), &sr.Intervention); err != nil {
			return nil, err
		}
	case "crash":
		if err := json.Unmarshal([]byte(data), &sr.Crash); err != nil {
			return nil, err
		}
	case "coep":
		if err := json.Unmarshal([]byte(data), &sr.COEP); err != nil {
			return nil, err
		}
	case "coop":
		if err := json.Unmarshal([]byte(data), &sr.COOP); err != nil {
			return nil, err
		}
	case "document-policy-violation":
		if err := json.Unmarshal([]byte(data), &sr.DocumentPolicy); err != nil {
			return nil, err
		}
	default:
		// Unknown type: preserved in RawJSON.
	}

	return sr, nil
}

// fillCSPFromReportingBody copies the camelCase fields browsers send in a
// Reporting API csp-violation body (https://www.w3.org/TR/CSP3/#cspviolationreportbody)
// into the snake_case fields of b, leaving any already-set values alone.
func fillCSPFromReportingBody(data string, b *CSPReportBody) error {
	var wire struct {
		Body struct {
			DocumentURL        string `json:"documentURL"`
			Referrer           string `json:"referrer"`
			BlockedURL         string `json:"blockedURL"`
			EffectiveDirective string `json:"effectiveDirective"`
			OriginalPolicy     string `json:"originalPolicy"`
			SourceFile         string `json:"sourceFile"`
			LineNumber         int32  `json:"lineNumber"`
			ColumnNumber       int32  `json:"columnNumber"`
			Sample             string `json:"sample"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(data), &wire); err != nil {
		return err
	}

	setIfEmpty := func(dst *string, src string) {
		if *dst == "" {
			*dst = src
		}
	}
	setIfEmpty(&b.DocumentURI, wire.Body.DocumentURL)
	setIfEmpty(&b.Referrer, wire.Body.Referrer)
	setIfEmpty(&b.BlockedURI, wire.Body.BlockedURL)
	setIfEmpty(&b.EffectiveDirective, wire.Body.EffectiveDirective)
	setIfEmpty(&b.ViolatedDirective, wire.Body.EffectiveDirective)
	setIfEmpty(&b.OriginalPolicy, wire.Body.OriginalPolicy)
	setIfEmpty(&b.SourceFile, wire.Body.SourceFile)
	setIfEmpty(&b.ScriptSample, wire.Body.Sample)
	if b.LineNumber == 0 {
		b.LineNumber = wire.Body.LineNumber
	}
	if b.ColumnNumber == 0 {
		b.ColumnNumber = wire.Body.ColumnNumber
	}
	return nil
}

// ParseReports decodes an application/reports+json body, which browsers
// send as a JSON array of reports, into one SecurityReport per entry. A
// bare report object is accepted as a batch of one.
func ParseReports(data, srv string) ([]*SecurityReport, error) {
	trimmed := bytes.TrimSpace([]byte(data))
	if len(trimmed) == 0 || trimmed[0] != '[' {
		sr, err := ParseReport(data, srv)
		if err != nil {
			return nil, err
		}
		return []*SecurityReport{sr}, nil
	}

	var raw []json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, err
	}

	reports := make([]*SecurityReport, 0, len(raw))
	for i, r := range raw {
		sr, err := ParseReport(string(r), srv)
		if err != nil {
			return nil, fmt.Errorf("report %d: %w", i, err)
		}
		reports = append(reports, sr)
	}
	return reports, nil
}

// ParseLegacyCSPReport decodes a legacy application/csp-report payload
// into a SecurityReport; Safari sends this format even to
// Reporting-Endpoints URLs. Legacy-only fields stay in RawJSON.
func ParseLegacyCSPReport(data, srv string) (*SecurityReport, error) {
	// Kebab-case wire format; mirrors reportto.CSPReport.
	var wrapper struct {
		CSPReport *struct {
			DocumentURI        string `json:"document-uri"`
			Referrer           string `json:"referrer"`
			ViolatedDirective  string `json:"violated-directive"`
			EffectiveDirective string `json:"effective-directive"`
			OriginalPolicy     string `json:"original-policy"`
			BlockedURI         string `json:"blocked-uri"`
			SourceFile         string `json:"source-file"`
			LineNumber         int32  `json:"line-number"`
			ColumnNumber       int32  `json:"column-number"`
		} `json:"csp-report"`
	}

	if err := json.Unmarshal([]byte(data), &wrapper); err != nil {
		return nil, err
	}
	if wrapper.CSPReport == nil {
		if isReportingAPIReport(data) {
			return ParseReport(data, srv)
		}
		return nil, fmt.Errorf("missing csp-report key")
	}

	body := wrapper.CSPReport
	return &SecurityReport{
		CSP: &CSPReport{
			Type: "csp-violation",
			URL:  body.DocumentURI,
			Body: CSPReportBody{
				DocumentURI:        body.DocumentURI,
				Referrer:           body.Referrer,
				BlockedURI:         body.BlockedURI,
				ViolatedDirective:  body.ViolatedDirective,
				EffectiveDirective: body.EffectiveDirective,
				OriginalPolicy:     body.OriginalPolicy,
				SourceFile:         body.SourceFile,
				LineNumber:         body.LineNumber,
				ColumnNumber:       body.ColumnNumber,
			},
		},
		ReportType: bigquery.NullString{StringVal: "csp-violation", Valid: true},
		RawJSON:    data,
		Time:       bigquery.NullDateTime{DateTime: civil.DateTimeOf(time.Now()), Valid: true},
		Service:    bigquery.NullString{StringVal: srv, Valid: true},
	}, nil
}

// isReportingAPIReport reports whether data is a single Reporting API
// report object, which iOS Safari sends under application/csp-report.
func isReportingAPIReport(data string) bool {
	var probe struct {
		Type string          `json:"type"`
		Body json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal([]byte(data), &probe); err != nil {
		return false
	}
	return probe.Type != "" && len(probe.Body) > 0
}

// WriteReportsToBigQuery streams report into project.dataset.table.
func WriteReportsToBigQuery(ctx context.Context, project, dataset, table string, report *SecurityReport) error {
	bq, err := bigquery.NewClient(ctx, project)
	if err != nil {
		return fmt.Errorf("connecting to bq: %w", err)
	}

	ins := bq.Dataset(dataset).Table(table).Inserter()
	if err := ins.Put(ctx, report); err != nil {
		return fmt.Errorf("uploading to bq: %w", err)
	}
	return nil
}

// UpdateReportsBQSchema reconciles project.dataset.table's schema with
// the inferred shape of SecurityReport.
func UpdateReportsBQSchema(ctx context.Context, project, dataset, table string) error {
	client, err := bigquery.NewClient(ctx, project)
	if err != nil {
		return fmt.Errorf("connecting to bq: %w", err)
	}

	t := client.Dataset(dataset).Table(table)
	md, err := t.Metadata(ctx)
	if err != nil {
		return fmt.Errorf("getting table meta: %w", err)
	}

	s, err := getReportSchema()
	if err != nil {
		return fmt.Errorf("infer schema: %w", err)
	}

	if _, err := t.Update(ctx, bigquery.TableMetadataToUpdate{Schema: s}, md.ETag); err != nil {
		return fmt.Errorf("updating table: %w", err)
	}

	return nil
}

func getReportSchema() (bigquery.Schema, error) {
	return bigquery.InferSchema(SecurityReport{})
}
