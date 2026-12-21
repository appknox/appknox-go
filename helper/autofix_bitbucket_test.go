package helper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBitbucketLatestAutofixPR(t *testing.T) {
	page := `{"values": [
	 {"id": 3, "state": "DECLINED", "created_on": "2026-10-03T00:00:00Z", "source": {"branch": {"name": "appknox-autofix/main"}, "commit": {"hash": "s3"}}, "links": {"html": {"href": "https://bitbucket.org/acme/app/pull-requests/3"}}},
	 {"id": 2, "state": "DECLINED", "created_on": "2026-10-02T00:00:00Z", "source": {"branch": {"name": "appknox-autofix/main"}, "commit": {"hash": "s2"}}, "links": {"html": {"href": "https://bitbucket.org/acme/app/pull-requests/2"}}}
	]}`
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(page))
	}))
	defer srv.Close()
	bb := newBitbucketClient(srv.URL, "acme/app", "tok")
	pr, open, err := bb.latestAutofixPR(context.Background(), "appknox-autofix/main", "main")
	require.NoError(t, err)
	assert.Equal(t, 3, pr.Number) // newest declined → reopen candidate (but reopen is unsupported)
	assert.Equal(t, 0, open)
	assert.Equal(t, "Bearer tok", gotAuth)
}

func TestBitbucketReopenIsUnsupported(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Write([]byte(`{}`)) // branch exists, no re-creation needed
	}))
	defer srv.Close()
	run := &autofixRun{ctx: context.Background(), forge: newBitbucketClient(srv.URL, "acme/app", "tok"), head: "appknox-autofix/main"}
	assert.False(t, run.reopen(&autofixPR{Number: 3, HeadSHA: "s3"}))
	// reopenPR() is answered locally (errReopenUnsupported), with no HTTP
	// call: only the preceding branchExists check reaches the server.
	assert.Equal(t, []string{"GET /repositories/acme/app/refs/branches/appknox-autofix/main"}, calls)
}

func TestBitbucketCreateAndUpdatePR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST":
			var body map[string]interface{}
			json.NewDecoder(r.Body).Decode(&body)
			source := body["source"].(map[string]interface{})["branch"].(map[string]interface{})
			assert.Equal(t, "appknox-autofix/main", source["name"])
			w.Write([]byte(`{"id": 5, "state": "OPEN", "links": {"html": {"href": "https://bitbucket.org/acme/app/pull-requests/5"}}}`))
		case "PUT":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "new title", body["title"])
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	bb := newBitbucketClient(srv.URL, "acme/app", "tok")
	pr, err := bb.createPR(context.Background(), "appknox-autofix/main", "main", "title", "body")
	require.NoError(t, err)
	assert.Equal(t, 5, pr.Number)
	assert.Equal(t, "open", pr.State)
	require.NoError(t, bb.updatePR(context.Background(), 5, "new title", "new body"))
}
