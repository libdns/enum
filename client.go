package enum

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const defaultBaseURL = "https://api.enum.co"

const (
	zoneService      = "enum.api.v1.DnsZoneService/"
	recordSetService = "enum.api.v1.DnsRecordSetService/"
	operationService = "enum.api.v1.OperationService/"
)

// changeTimeout bounds one change, including waiting for an open change to
// the same record set, when the caller's context has no deadline.
const changeTimeout = 5 * time.Minute

// waitSlice is how long one WaitOperation call holds; the API allows at most 60 seconds.
const waitSlice = 60 * time.Second

var pollInterval = 2 * time.Second

const (
	reasonNotFound            = "NOT_FOUND"
	reasonOperationInProgress = "OPERATION_IN_PROGRESS"
	reasonTooManyWaits        = "TOO_MANY_WAITS"
)

// retryableReasons are sent again after the RetryInfo delay. Changes carry a
// request ID, so a repeat after a lost answer does not change anything twice.
var retryableReasons = map[string]bool{
	"RATE_LIMITED":        true,
	"UNAVAILABLE":         true,
	"INTERNAL":            true,
	"REQUEST_IN_PROGRESS": true,
	"CANCELLED":           true,
}

type zone struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

type recordSet struct {
	ID         string        `json:"id,omitempty"`
	Name       string        `json:"name,omitempty"`
	Type       string        `json:"type,omitempty"`
	TimeToLive string        `json:"timeToLive,omitempty"`
	Records    []recordValue `json:"records,omitempty"`
}

type recordValue struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled,omitempty"`
}

type operation struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Error *struct {
		Reason string `json:"reason"`
	} `json:"error,omitempty"`
}

func (o *operation) ended() bool {
	switch o.State {
	case "OPERATION_STATE_SUCCEEDED", "OPERATION_STATE_FAILED", "OPERATION_STATE_CANCELLED":
		return true
	}

	return false
}

// err returns an error for a failed or cancelled operation, else nil.
func (o *operation) err() error {
	switch o.State {
	case "OPERATION_STATE_CANCELLED":
		return fmt.Errorf("operation %s cancelled", o.ID)
	case "OPERATION_STATE_FAILED":
		reason := "unknown reason"
		if o.Error != nil && o.Error.Reason != "" {
			reason = o.Error.Reason
		}

		return fmt.Errorf("operation %s failed: %s", o.ID, reason)
	}

	return nil
}

type changeResponse struct {
	DnsRecordSet recordSet  `json:"dnsRecordSet"`
	Operation    *operation `json:"operation"`
}

// apiError is a failed request. Reason is the enum error reason, such as NOT_FOUND.
type apiError struct {
	Status     int
	Reason     string
	Metadata   map[string]string
	RetryDelay time.Duration
}

func (e *apiError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}

	return fmt.Sprintf("%s (HTTP %d)", e.Reason, e.Status)
}

func reasonOf(err error) string {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		return apiErr.Reason
	}

	return ""
}

func isNotFound(err error) bool {
	return reasonOf(err) == reasonNotFound
}

// findZone returns the zone with this name. A zone being deleted is skipped,
// since a new zone of the same name may exist next to it.
func (p *Provider) findZone(ctx context.Context, name string) (zone, error) {
	var resp struct {
		DnsZones []zone `json:"dnsZones"`
	}

	if err := p.call(ctx, zoneService+"ListDnsZones", map[string]string{"projectId": p.ProjectID, "name": name}, &resp); err != nil {
		return zone{}, err
	}

	for _, z := range resp.DnsZones {
		if z.State != "RESOURCE_STATE_DELETING" {
			return z, nil
		}
	}

	return zone{}, fmt.Errorf("zone %s not found in project %s", name, p.ProjectID)
}

func (p *Provider) listZones(ctx context.Context) ([]zone, error) {
	var zones []zone

	for token := ""; ; {
		var resp struct {
			DnsZones      []zone `json:"dnsZones"`
			NextPageToken string `json:"nextPageToken"`
		}

		req := map[string]any{"projectId": p.ProjectID, "pageSize": 500, "pageToken": token}
		if err := p.call(ctx, zoneService+"ListDnsZones", req, &resp); err != nil {
			return nil, err
		}

		for _, z := range resp.DnsZones {
			if z.State != "RESOURCE_STATE_DELETING" {
				zones = append(zones, z)
			}
		}

		if token = resp.NextPageToken; token == "" {
			return zones, nil
		}
	}
}

// listRecordSets lists the record sets of a zone, limited to name and type when they are set.
func (p *Provider) listRecordSets(ctx context.Context, zoneID, name, typ string) ([]recordSet, error) {
	var sets []recordSet

	for token := ""; ; {
		var resp struct {
			DnsRecordSets []recordSet `json:"dnsRecordSets"`
			NextPageToken string      `json:"nextPageToken"`
		}

		req := map[string]any{"projectId": p.ProjectID, "zoneId": zoneID, "pageSize": 500, "pageToken": token}
		if name != "" {
			req["name"] = name
		}
		if typ != "" {
			req["type"] = typ
		}

		if err := p.call(ctx, recordSetService+"ListDnsRecordSets", req, &resp); err != nil {
			return nil, err
		}

		sets = append(sets, resp.DnsRecordSets...)

		if token = resp.NextPageToken; token == "" {
			return sets, nil
		}
	}
}

func (p *Provider) createRecordSet(ctx context.Context, zoneID string, set recordSet) (recordSet, error) {
	req := map[string]any{
		"projectId": p.ProjectID,
		"zoneId":    zoneID,
		"name":      set.Name,
		"type":      set.Type,
		"records":   set.Records,
	}
	if set.TimeToLive != "" {
		req["timeToLive"] = set.TimeToLive
	}

	return p.change(ctx, recordSetService+"CreateDnsRecordSet", req)
}

func (p *Provider) updateRecordSet(ctx context.Context, id string, set recordSet) (recordSet, error) {
	mask := "records"
	if set.TimeToLive != "" {
		mask = "timeToLive,records"
	}

	req := map[string]any{
		"projectId":    p.ProjectID,
		"id":           id,
		"dnsRecordSet": recordSet{TimeToLive: set.TimeToLive, Records: set.Records},
		"updateMask":   mask,
	}

	return p.change(ctx, recordSetService+"UpdateDnsRecordSet", req)
}

func (p *Provider) addRecordSetValue(ctx context.Context, zoneID, name, typ, ttl, content string) (recordSet, error) {
	req := map[string]any{
		"projectId": p.ProjectID,
		"zoneId":    zoneID,
		"name":      name,
		"type":      typ,
		"value":     recordValue{Content: content},
	}
	if ttl != "" {
		req["timeToLive"] = ttl
	}

	return p.change(ctx, recordSetService+"AddDnsRecordSetValue", req)
}

func (p *Provider) removeRecordSetValue(ctx context.Context, zoneID, name, typ, content string) error {
	req := map[string]any{
		"projectId": p.ProjectID,
		"zoneId":    zoneID,
		"name":      name,
		"type":      typ,
		"content":   content,
	}

	_, err := p.change(ctx, recordSetService+"RemoveDnsRecordSetValue", req)

	return err
}

// change sends a change and waits until its operation has succeeded. While
// another change to the same record set is open, it waits for that one to end
// and sends the change again, with the same request ID.
func (p *Provider) change(ctx context.Context, method string, req map[string]any) (recordSet, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, changeTimeout)
		defer cancel()
	}

	requestID := make([]byte, 16)
	if _, err := rand.Read(requestID); err != nil {
		return recordSet{}, err
	}
	req["requestId"] = hex.EncodeToString(requestID)

	var resp changeResponse

	for {
		err := p.call(ctx, method, req, &resp)

		var apiErr *apiError
		if err == nil || !errors.As(err, &apiErr) || apiErr.Reason != reasonOperationInProgress || apiErr.Metadata["operation_id"] == "" {
			if err != nil {
				return recordSet{}, err
			}

			break
		}

		if _, err := p.wait(ctx, &operation{ID: apiErr.Metadata["operation_id"]}); err != nil {
			return recordSet{}, fmt.Errorf("waiting for open operation: %w", err)
		}
	}

	if resp.Operation == nil {
		return resp.DnsRecordSet, nil
	}

	op, err := p.wait(ctx, resp.Operation)
	if err != nil {
		return recordSet{}, err
	}

	if err := op.err(); err != nil {
		return recordSet{}, err
	}

	return resp.DnsRecordSet, nil
}

// wait returns the operation once it has ended. It falls back to
// GetOperation when the token holds too many open waits.
func (p *Provider) wait(ctx context.Context, op *operation) (*operation, error) {
	useGet := false

	for !op.ended() {
		var resp struct {
			Operation *operation `json:"operation"`
		}

		if useGet {
			if err := sleep(ctx, pollInterval); err != nil {
				return op, fmt.Errorf("operation %s still %s: %w", op.ID, op.State, err)
			}

			if err := p.call(ctx, operationService+"GetOperation", map[string]string{"id": op.ID}, &resp); err != nil {
				return op, err
			}
		} else {
			timeout := waitSlice
			if deadline, ok := ctx.Deadline(); ok {
				timeout = min(timeout, time.Until(deadline))
			}

			if timeout < time.Second {
				<-ctx.Done()
				return op, fmt.Errorf("operation %s still %s: %w", op.ID, op.State, ctx.Err())
			}

			req := map[string]string{"id": op.ID, "timeout": fmt.Sprintf("%ds", int(timeout/time.Second))}

			err := p.call(ctx, operationService+"WaitOperation", req, &resp)
			if reasonOf(err) == reasonTooManyWaits {
				useGet = true
				continue
			}

			if err != nil {
				return op, err
			}
		}

		if resp.Operation != nil {
			op = resp.Operation
		}
	}

	return op, nil
}

// call sends one request and retries the reasons enum marks as retryable.
func (p *Provider) call(ctx context.Context, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}

	for {
		err = p.do(ctx, method, body, out)

		var apiErr *apiError
		if err == nil || !errors.As(err, &apiErr) || !retryableReasons[apiErr.Reason] {
			return err
		}

		delay := apiErr.RetryDelay
		if delay <= 0 {
			delay = pollInterval
		}

		if sleep(ctx, delay) != nil {
			return err
		}
	}
}

func (p *Provider) do(ctx context.Context, method string, body []byte, out any) error {
	baseURL := defaultBaseURL
	if p.baseURL != "" {
		baseURL = p.baseURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+p.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusOK {
		return parseError(resp.StatusCode, data)
	}

	return json.Unmarshal(data, out)
}

// parseError reads the reason, its metadata and the retry delay from an error
// body: {"code", "message", "details": [{"type", "debug"}]}. The message is the
// reason when the details are missing.
func parseError(status int, data []byte) *apiError {
	var body struct {
		Message string `json:"message"`
		Details []struct {
			Type  string `json:"type"`
			Debug struct {
				Reason     string            `json:"reason"`
				Domain     string            `json:"domain"`
				Metadata   map[string]string `json:"metadata"`
				RetryDelay string            `json:"retryDelay"`
			} `json:"debug"`
		} `json:"details"`
	}

	apiErr := &apiError{Status: status}

	if json.Unmarshal(data, &body) != nil {
		return apiErr
	}

	for _, d := range body.Details {
		switch {
		case d.Type == "google.rpc.ErrorInfo" && d.Debug.Domain == "enum.co":
			apiErr.Reason = d.Debug.Reason
			apiErr.Metadata = d.Debug.Metadata
		case d.Type == "google.rpc.RetryInfo":
			apiErr.RetryDelay, _ = time.ParseDuration(d.Debug.RetryDelay)
		}
	}

	if apiErr.Reason == "" {
		apiErr.Reason = body.Message
	}

	return apiErr
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func quoteTXT(text string) string {
	var b strings.Builder

	b.WriteByte('"')
	for i := 0; i < len(text); i++ {
		c := text[i]

		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < ' ' || c > '~':
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')

	return b.String()
}

func unquoteTXT(content string) string {
	var b strings.Builder

	quoted := false
	for i := 0; i < len(content); i++ {
		c := content[i]

		switch {
		case c == '"':
			quoted = !quoted
		case c == ' ' && !quoted:
		case c == '\\' && i+3 < len(content) && isDigits(content[i+1:i+4]):
			n, _ := strconv.Atoi(content[i+1 : i+4])
			b.WriteByte(byte(n))
			i += 3
		case c == '\\' && i+1 < len(content):
			b.WriteByte(content[i+1])
			i++
		default:
			b.WriteByte(c)
		}
	}

	return b.String()
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}
