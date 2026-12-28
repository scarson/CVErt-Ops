// ABOUTME: Tests the DNS proof of ownership of SSO email domains through the HTTP API.
// ABOUTME: The server's resolver asks a DNS server of the test, which answers over UDP on the loopback address.
package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// testDNS is a DNS server for TXT records. A name it has no records for does not exist.
type testDNS struct {
	mu      sync.Mutex
	records map[string][][]string // the strings of each TXT record, by name with its final dot
	failing bool                  // answers SERVFAIL
	asked   int
}

func (d *testDNS) set(name string, records ...[]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records = map[string][][]string{name + ".": records}
}

func (d *testDNS) setFailing(failing bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failing = failing
}

func (d *testDNS) lookups() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked
}

func (d *testDNS) answer(query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	question := msg.Questions[0]
	records := d.records[question.Name.String()]
	reply := dnsmessage.Message{ //nolint:exhaustruct // no authorities or additionals
		Header:    dnsmessage.Header{ID: msg.ID, Response: true, RecursionAvailable: true}, //nolint:exhaustruct // the flags that matter
		Questions: msg.Questions,
	}
	switch {
	case d.failing:
		reply.RCode = dnsmessage.RCodeServerFailure
	case len(records) == 0:
		reply.RCode = dnsmessage.RCodeNameError
	}
	if reply.RCode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeTXT {
		for _, txt := range records {
			reply.Answers = append(reply.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 1}, //nolint:exhaustruct // Pack sets type and length
				Body:   &dnsmessage.TXTResource{TXT: txt},
			})
		}
	}
	return reply.Pack()
}

// startTestDNS starts a testDNS and returns it with a resolver that asks only it.
func startTestDNS(t *testing.T) (*testDNS, *net.Resolver) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // closed by the cleanup
	if err != nil {
		t.Fatalf("listen for DNS: %v", err)
	}
	dns := &testDNS{} //nolint:exhaustruct // starts without records
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return // closed
			}
			reply, err := dns.answer(buf[:n])
			if err != nil {
				t.Errorf("answer a DNS query: %v", err)
				continue
			}
			if _, err := conn.WriteTo(reply, from); err != nil {
				t.Errorf("send a DNS answer: %v", err)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return dns, &net.Resolver{ //nolint:exhaustruct // StrictErrors stays off, as in net.DefaultResolver
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "udp", conn.LocalAddr().String())
		},
	}
}

// newDomainServer returns a server that checks the ownership of email domains with a testDNS.
func newDomainServer(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server, *testDNS) {
	t.Helper()
	dns, resolver := startTestDNS(t)
	srv, ts := newRegisterServerWithDeps(t, db, "open", testJWTSecret, "", ServerDeps{DNSResolver: resolver}) //nolint:exhaustruct // test
	srv.cfg.SSOEncryptionKey = hex.EncodeToString([]byte("12345678901234567890123456789012"))
	srv.cfg.SSODomainVerification = true
	return srv, ts, dns
}

func doVerifySSODomain(t *testing.T, ts *httptest.Server, accessToken, orgID, domain string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/sso/domains/"+domain+"/verify", bytes.NewBufferString(""))
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("verify SSO domain: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	return resp.StatusCode, string(body)
}

// getSSODomains returns the domains of GET /sso by name.
func getSSODomains(t *testing.T, ts *httptest.Server, accessToken, orgID string) map[string]ssoDomain {
	t.Helper()
	resp := doGetSSO(t, t.Context(), ts, accessToken, orgID)
	defer resp.Body.Close() //nolint:errcheck // test
	var got ssoResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET sso = %d (%v), want 200", resp.StatusCode, err)
	}
	domains := map[string]ssoDomain{}
	for _, d := range got.Domains {
		domains[d.Domain] = d
	}
	return domains
}

// discovered returns the connection ID that discovery gives for an address, "" for none.
func discovered(t *testing.T, ts *httptest.Server, email string) string {
	t.Helper()
	resp := doDiscover(t, t.Context(), ts, email)
	defer resp.Body.Close() //nolint:errcheck // test
	var got discoverResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("discover = %d (%v), want 200", resp.StatusCode, err)
	}
	return got.ConnectionID
}

func TestVerifySSODomain(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, ts, dns := newDomainServer(t, db)
	token, orgID := setupSSOWithDomains(t, db, srv, ts, "owner@example.com", []string{"acme.com", "acme.org"}, true)

	pending := getSSODomains(t, ts, token, orgID)["acme.com"]
	if pending.Status != "pending" || pending.RecordName != "_cvert-ops-challenge.acme.com" || len(pending.RecordValue) != 64 {
		t.Fatalf("listed domain = %+v, want it pending with its record", pending)
	}
	refuse := func(why string, status int, detail string) {
		t.Helper()
		if got, body := doVerifySSODomain(t, ts, token, orgID, "acme.com"); got != status || !strings.Contains(body, detail) {
			t.Errorf("%s: verify = %d %s, want %d with %q", why, got, body, status, detail)
		}
		if id := discovered(t, ts, "user@acme.com"); id != "" {
			t.Errorf("%s: discovery finds connection %s, want none", why, id)
		}
	}

	refuse("no record", http.StatusUnprocessableEntity, "no TXT record found at _cvert-ops-challenge.acme.com")
	dns.set("acme.com", []string{pending.RecordValue})
	refuse("record at the domain itself", http.StatusUnprocessableEntity, "no TXT record found")
	dns.set(pending.RecordName, []string{getSSODomains(t, ts, token, orgID)["acme.org"].RecordValue})
	refuse("value of another domain", http.StatusUnprocessableEntity, "has another value")
	dns.set(pending.RecordName, []string{pending.RecordValue})
	dns.setFailing(true)
	refuse("failing DNS server", http.StatusBadGateway, "the DNS lookup of _cvert-ops-challenge.acme.com failed")

	// One of several records is enough, and one record can come in several strings.
	dns.setFailing(false)
	dns.set(pending.RecordName, []string{"another value"}, []string{pending.RecordValue[:10], pending.RecordValue[10:]})
	if got, body := doVerifySSODomain(t, ts, token, orgID, "ACME.com"); got != http.StatusOK || !strings.Contains(body, `"status":"verified"`) {
		t.Fatalf("verify = %d %s, want 200 and verified", got, body)
	}
	domains := getSSODomains(t, ts, token, orgID)
	if want := (ssoDomain{Domain: "acme.com", Status: "verified", RecordName: "", RecordValue: ""}); domains["acme.com"] != want {
		t.Errorf("verified domain = %+v, want %+v", domains["acme.com"], want)
	}
	if domains["acme.org"].Status != "pending" {
		t.Errorf("the other domain = %+v, want it pending", domains["acme.org"])
	}
	if discovered(t, ts, "user@acme.com") == "" {
		t.Error("discovery finds no connection for the verified domain")
	}
	for _, email := range []string{"user@acme.org", "user@sub.acme.com"} {
		if id := discovered(t, ts, email); id != "" {
			t.Errorf("discovery finds connection %s for %s, whose domain is not verified", id, email)
		}
	}

	// The record is not needed any more.
	dns.setFailing(true)
	asked := dns.lookups()
	if got, body := doVerifySSODomain(t, ts, token, orgID, "acme.com"); got != http.StatusOK {
		t.Errorf("verify again = %d %s, want 200", got, body)
	}
	if again := dns.lookups(); again != asked {
		t.Errorf("verifying a verified domain asked the DNS server %d times, want none", again-asked)
	}
	if got, _ := doVerifySSODomain(t, ts, token, orgID, "acme.net"); got != http.StatusNotFound {
		t.Errorf("verify a domain that is not listed = %d, want 404", got)
	}
}

// TestVerifySSODomain_OtherOrgListsIt checks that listing a domain does not keep its owner from
// verifying it, and that each organization needs its own value.
func TestVerifySSODomain_OtherOrgListsIt(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, ts, dns := newDomainServer(t, db)
	firstToken, firstOrg := setupSSOWithDomains(t, db, srv, ts, "first@example.com", []string{"acme.com"}, true)
	ownerToken, ownerOrg := setupSSOWithDomains(t, db, srv, ts, "owner@example.com", []string{"acme.com"}, true)

	first := getSSODomains(t, ts, firstToken, firstOrg)["acme.com"]
	owner := getSSODomains(t, ts, ownerToken, ownerOrg)["acme.com"]
	dns.set(owner.RecordName, []string{owner.RecordValue})
	if got, body := doVerifySSODomain(t, ts, firstToken, firstOrg, "acme.com"); got != http.StatusUnprocessableEntity {
		t.Errorf("verify with the record of another org = %d %s, want 422", got, body)
	}
	if got, body := doVerifySSODomain(t, ts, ownerToken, ownerOrg, "acme.com"); got != http.StatusOK {
		t.Fatalf("the owner verifies = %d %s, want 200", got, body)
	}
	dns.set(owner.RecordName, []string{first.RecordValue})
	if got, body := doVerifySSODomain(t, ts, firstToken, firstOrg, "acme.com"); got != http.StatusConflict || !strings.Contains(body, "another organization") {
		t.Errorf("verify a domain another org has verified = %d %s, want 409", got, body)
	}
}

// TestSSODomainVerificationOff checks SSO_DOMAIN_VERIFICATION=false: a listed domain counts at
// once, nothing is looked up, and no domain is verified once the setting is on again.
func TestSSODomainVerificationOff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, ts, dns := newDomainServer(t, db)
	srv.cfg.SSODomainVerification = false
	token, orgID := setupSSOWithDomains(t, db, srv, ts, "owner@example.com", []string{"acme.com"}, true)

	if want := (ssoDomain{Domain: "acme.com", Status: "unchecked", RecordName: "", RecordValue: ""}); getSSODomains(t, ts, token, orgID)["acme.com"] != want {
		t.Errorf("listed domain = %+v, want %+v", getSSODomains(t, ts, token, orgID)["acme.com"], want)
	}
	if discovered(t, ts, "user@acme.com") == "" {
		t.Error("discovery finds no connection for the listed domain")
	}
	if got, body := doVerifySSODomain(t, ts, token, orgID, "acme.com"); got != http.StatusConflict {
		t.Errorf("verify = %d %s, want 409", got, body)
	}
	if n := dns.lookups(); n != 0 {
		t.Errorf("the DNS server was asked %d times, want none", n)
	}

	srv.cfg.SSODomainVerification = true
	if id := discovered(t, ts, "user@acme.com"); id != "" {
		t.Errorf("with the setting on again, discovery finds connection %s for an unverified domain", id)
	}
}

func TestSSODomains_RefusesPublicSuffixes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, ts := newSSOServer(t, db)
	token, orgID := setupSSOWithDomains(t, db, srv, ts, "owner@example.com", nil, true)
	for domain, want := range map[string]int{
		"co.uk":         http.StatusUnprocessableEntity,
		"example.co.uk": http.StatusOK,
		"github.io":     http.StatusOK, // a private suffix, whose owner can prove control of it
		"corp.internal": http.StatusOK, // no public suffix is known for it
	} {
		resp := doPutSSODomains(t, t.Context(), ts, token, orgID, `{"domains":["`+domain+`"]}`)
		resp.Body.Close() //nolint:errcheck,gosec // test
		if resp.StatusCode != want {
			t.Errorf("list %s = %d, want %d", domain, resp.StatusCode, want)
		}
	}
}
