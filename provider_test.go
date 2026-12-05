package enum

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestTXT(t *testing.T) {
	for _, tc := range []struct{ text, quoted string }{
		{"hello world", `"hello world"`},
		{`a"b\c`, `"a\"b\\c"`},
		{"ä", `"\195\164"`},
	} {
		if got := quoteTXT(tc.text); got != tc.quoted {
			t.Errorf("quoteTXT(%q) = %s, want %s", tc.text, got, tc.quoted)
		}

		if got := unquoteTXT(tc.quoted); got != tc.text {
			t.Errorf("unquoteTXT(%s) = %q, want %q", tc.quoted, got, tc.text)
		}
	}

	if got := unquoteTXT(`"abc" "def"`); got != "abcdef" {
		t.Errorf("unquoteTXT of split strings = %q", got)
	}
}

// fakeAPI answers each method with the next queued response, or with handler.
type fakeAPI struct {
	t *testing.T

	mu       sync.Mutex
	queue    map[string][]string
	calls    []string
	requests map[string][]map[string]any
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Provider) {
	t.Helper()

	pollInterval = time.Millisecond

	f := &fakeAPI{t: t, queue: map[string][]string{}, requests: map[string][]map[string]any{}}

	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)

	f.on("ListDnsZones", `200 {"dnsZones":[{"id":"zone","name":"example.com","state":"RESOURCE_STATE_READY"}]}`)

	return f, &Provider{APIKey: "key", ProjectID: "proj", baseURL: srv.URL}
}

// on queues responses for a method, each "<status> <body>".
func (f *fakeAPI) on(method string, responses ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.queue[method] = append(f.queue[method], responses...)
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer key" {
		f.t.Errorf("unexpected Authorization header %q", r.Header.Get("Authorization"))
	}

	method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	f.calls = append(f.calls, method)

	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.requests[method] = append(f.requests[method], req)

	queue := f.queue[method]
	if len(queue) == 0 {
		f.t.Errorf("unexpected call %s %v", method, req)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// The last response repeats.
	resp := queue[0]
	if len(queue) > 1 {
		f.queue[method] = queue[1:]
	}

	status, body, _ := strings.Cut(resp, " ")
	code, _ := strconv.Atoi(status)
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

func (f *fakeAPI) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.calls...)
}

func (f *fakeAPI) request(method string, i int) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.requests[method][i]
}

func apiErr(status int, reason, extra string) string {
	return strconv.Itoa(status) + ` {"code":"x","message":"` + reason + `","details":[{"type":"google.rpc.ErrorInfo","value":"","debug":{"reason":"` + reason + `","domain":"enum.co"` + extra + `}}]}`
}

const txtSet = `"dnsRecordSet":{"id":"set","name":"_acme-challenge.example.com.","type":"TXT","timeToLive":"120s","records":[{"content":"\"token\""}]}`

func changed(state string) string {
	return `200 {` + txtSet + `,"operation":{"id":"op","state":"` + state + `"}}`
}

func waited(id, state, reason string) string {
	op := `{"id":"` + id + `","state":"` + state + `"`
	if reason != "" {
		op += `,"error":{"reason":"` + reason + `"}`
	}

	return `200 {"operation":` + op + `}}`
}

func equal(a, b []string) bool {
	return strings.Join(a, ",") == strings.Join(b, ",")
}

func TestAppendRecordsWaitsForOperation(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue", changed("OPERATION_STATE_PENDING"))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_RUNNING", ""), waited("op", "OPERATION_STATE_SUCCEEDED", ""))

	records, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"ListDnsZones", "AddDnsRecordSetValue", "WaitOperation", "WaitOperation"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}

	add := f.request("AddDnsRecordSetValue", 0)
	if add["name"] != "_acme-challenge.example.com" || add["type"] != "TXT" || add["zoneId"] != "zone" || add["projectId"] != "proj" {
		t.Errorf("unexpected add request %v", add)
	}
	if _, ok := add["timeToLive"]; ok {
		t.Errorf("a TTL of 0 must be left out, got %v", add["timeToLive"])
	}
	if add["value"].(map[string]any)["content"] != `"token"` {
		t.Errorf("unexpected value %v", add["value"])
	}
	if add["requestId"] == "" || add["requestId"] == nil {
		t.Errorf("missing requestId")
	}

	if wait := f.request("WaitOperation", 0); wait["id"] != "op" {
		t.Errorf("unexpected wait request %v", wait)
	}

	want := libdns.TXT{Name: "_acme-challenge", TTL: 120 * time.Second, Text: "token"}
	if len(records) != 1 || records[0].RR() != want.RR() {
		t.Errorf("got %+v, want %+v", records, want)
	}
}

func TestAppendRecordsOperationFailed(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue", changed("OPERATION_STATE_PENDING"))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_FAILED", "RECORD_SET_CONFLICT"))

	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err == nil || !strings.Contains(err.Error(), "RECORD_SET_CONFLICT") {
		t.Fatalf("err = %v, want RECORD_SET_CONFLICT", err)
	}
}

func TestAppendRecordsOperationDoesNotEnd(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue", changed("OPERATION_STATE_RUNNING"))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_RUNNING", ""))

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err == nil || !strings.Contains(err.Error(), "still OPERATION_STATE_RUNNING") {
		t.Fatalf("err = %v, want still running", err)
	}
}

func TestAppendRecordsWaitsForOpenOperation(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue",
		apiErr(409, "OPERATION_IN_PROGRESS", `,"metadata":{"operation_id":"op-open"}`),
		changed("OPERATION_STATE_SUCCEEDED"))
	f.on("WaitOperation", waited("op-open", "OPERATION_STATE_SUCCEEDED", ""))

	if _, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	}); err != nil {
		t.Fatal(err)
	}

	if want := []string{"ListDnsZones", "AddDnsRecordSetValue", "WaitOperation", "AddDnsRecordSetValue"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}

	if f.request("WaitOperation", 0)["id"] != "op-open" {
		t.Errorf("did not wait for the open operation")
	}

	if f.request("AddDnsRecordSetValue", 0)["requestId"] != f.request("AddDnsRecordSetValue", 1)["requestId"] {
		t.Errorf("resend must keep the request ID")
	}
}

func TestAppendRecordsTooManyWaitsGetsOperation(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue", changed("OPERATION_STATE_PENDING"))
	f.on("WaitOperation", apiErr(429, "TOO_MANY_WAITS", ""))
	f.on("GetOperation", waited("op", "OPERATION_STATE_RUNNING", ""), waited("op", "OPERATION_STATE_SUCCEEDED", ""))

	if _, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	}); err != nil {
		t.Fatal(err)
	}

	if want := []string{"ListDnsZones", "AddDnsRecordSetValue", "WaitOperation", "GetOperation", "GetOperation"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}
}

func TestAppendRecordsRetriesRateLimited(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("AddDnsRecordSetValue",
		`429 {"code":"resource_exhausted","message":"RATE_LIMITED","details":[{"type":"google.rpc.ErrorInfo","debug":{"reason":"RATE_LIMITED","domain":"enum.co"}},{"type":"google.rpc.RetryInfo","debug":{"retryDelay":"0.01s"}}]}`,
		changed("OPERATION_STATE_SUCCEEDED"))

	if _, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	}); err != nil {
		t.Fatal(err)
	}

	if want := []string{"ListDnsZones", "AddDnsRecordSetValue", "AddDnsRecordSetValue"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}
}

func TestUnauthenticated(t *testing.T) {
	f, p := newFakeAPI(t)
	f.queue["ListDnsZones"] = nil
	f.on("ListDnsZones", apiErr(401, "UNAUTHENTICATED", ""))

	_, err := p.GetRecords(context.Background(), "example.com.")
	if err == nil || !strings.Contains(err.Error(), "UNAUTHENTICATED") {
		t.Fatalf("err = %v, want UNAUTHENTICATED", err)
	}

	if len(f.methods()) != 1 {
		t.Errorf("must not retry, calls = %v", f.methods())
	}
}

func TestSkipsDeletingZone(t *testing.T) {
	f, p := newFakeAPI(t)
	f.queue["ListDnsZones"] = nil
	f.on("ListDnsZones", `200 {"dnsZones":[{"id":"old","name":"example.com","state":"RESOURCE_STATE_DELETING"},{"id":"zone","name":"example.com","state":"RESOURCE_STATE_READY"}]}`)
	f.on("ListDnsRecordSets", `200 {"dnsRecordSets":[]}`)

	if _, err := p.GetRecords(context.Background(), "example.com."); err != nil {
		t.Fatal(err)
	}

	if f.request("ListDnsRecordSets", 0)["zoneId"] != "zone" {
		t.Errorf("used the zone being deleted")
	}
}

func TestGetRecordsPages(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("ListDnsRecordSets",
		`200 {"dnsRecordSets":[{"id":"a","name":"www.example.com.","type":"A","timeToLive":"300s","records":[{"content":"192.0.2.1"},{"content":"192.0.2.9","disabled":true}]}],"nextPageToken":"next"}`,
		`200 {"dnsRecordSets":[{"id":"b","name":"example.com.","type":"TXT","timeToLive":"3600s","records":[{"content":"\"v=spf1 -all\""}]}]}`)

	records, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}

	if f.request("ListDnsRecordSets", 1)["pageToken"] != "next" {
		t.Errorf("second page not requested with the token")
	}

	if len(records) != 2 {
		t.Fatalf("got %d records, want 2 (disabled values skipped): %+v", len(records), records)
	}

	if rr := records[0].RR(); rr.Name != "www" || rr.Type != "A" || rr.Data != "192.0.2.1" || rr.TTL != 300*time.Second {
		t.Errorf("unexpected first record %+v", rr)
	}

	if rr := records[1].RR(); rr.Name != "@" || rr.Data != "v=spf1 -all" {
		t.Errorf("unexpected second record %+v", rr)
	}
}

func TestSetRecordsUpdatesExistingSet(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("ListDnsRecordSets", `200 {"dnsRecordSets":[{"id":"set","name":"_acme-challenge.example.com.","type":"TXT"}]}`)
	f.on("UpdateDnsRecordSet", changed("OPERATION_STATE_PENDING"))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_SUCCEEDED", ""))

	records, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", TTL: 120 * time.Second, Text: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}

	list := f.request("ListDnsRecordSets", 0)
	if list["name"] != "_acme-challenge.example.com" || list["type"] != "TXT" {
		t.Errorf("unexpected list request %v", list)
	}

	update := f.request("UpdateDnsRecordSet", 0)
	if update["id"] != "set" || update["updateMask"] != "timeToLive,records" {
		t.Errorf("unexpected update request %v", update)
	}
	if set := update["dnsRecordSet"].(map[string]any); set["timeToLive"] != "120s" {
		t.Errorf("unexpected update body %v", set)
	}

	want := libdns.TXT{Name: "_acme-challenge", TTL: 120 * time.Second, Text: "token"}
	if len(records) != 1 || records[0].RR() != want.RR() {
		t.Errorf("got %+v, want %+v", records, want)
	}
}

func TestSetRecordsCreatesMissingSet(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("ListDnsRecordSets", `200 {"dnsRecordSets":[]}`)
	f.on("CreateDnsRecordSet", changed("OPERATION_STATE_PENDING"))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_SUCCEEDED", ""))

	if _, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", TTL: 120 * time.Second, Text: "token"},
	}); err != nil {
		t.Fatal(err)
	}

	create := f.request("CreateDnsRecordSet", 0)
	if create["name"] != "_acme-challenge.example.com" || create["timeToLive"] != "120s" || create["zoneId"] != "zone" {
		t.Errorf("unexpected create request %v", create)
	}

	if want := []string{"ListDnsZones", "ListDnsRecordSets", "CreateDnsRecordSet", "WaitOperation"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}
}

func TestDeleteRecordsWaitsAndIgnoresGone(t *testing.T) {
	f, p := newFakeAPI(t)
	f.on("ListDnsRecordSets", `200 {"dnsRecordSets":[{"id":"set","name":"_acme-challenge.example.com.","type":"TXT","timeToLive":"120s","records":[{"content":"\"a\""},{"content":"\"b\""}]}]}`)
	f.on("RemoveDnsRecordSetValue", changed("OPERATION_STATE_PENDING"), apiErr(404, "NOT_FOUND", ""))
	f.on("WaitOperation", waited("op", "OPERATION_STATE_SUCCEEDED", ""))

	deleted, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "a"},
		libdns.TXT{Name: "_acme-challenge", Text: "b"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(deleted) != 2 {
		t.Errorf("deleted %d records, want 2", len(deleted))
	}

	remove := f.request("RemoveDnsRecordSetValue", 0)
	if remove["content"] != `"a"` || remove["name"] != "_acme-challenge.example.com." {
		t.Errorf("unexpected remove request %v", remove)
	}

	if want := []string{"ListDnsZones", "ListDnsRecordSets", "RemoveDnsRecordSetValue", "WaitOperation", "RemoveDnsRecordSetValue"}; !equal(f.methods(), want) {
		t.Errorf("calls = %v, want %v", f.methods(), want)
	}
}

func TestListZones(t *testing.T) {
	f, p := newFakeAPI(t)
	f.queue["ListDnsZones"] = nil
	f.on("ListDnsZones", `200 {"dnsZones":[{"id":"a","name":"example.com","state":"RESOURCE_STATE_READY"},{"id":"b","name":"old.example","state":"RESOURCE_STATE_DELETING"}]}`)

	zones, err := p.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(zones) != 1 || zones[0].Name != "example.com." {
		t.Errorf("got %+v", zones)
	}
}
