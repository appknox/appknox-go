package helper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitLabLatestAutofixPR(t *testing.T) {
	mrs := `[
	 {"iid": 3, "state": "closed", "merged_at": null, "created_at": "2026-10-03T00:00:00Z", "source_branch": "appknox-autofix/main", "sha": "s3"},
	 {"iid": 2, "state": "closed", "merged_at": null, "created_at": "2026-10-02T00:00:00Z", "source_branch": "appknox-autofix/main", "sha": "s2"},
	 {"iid": 1, "state": "merged", "merged_at": "2026-10-01T05:00:00Z", "created_at": "2026-10-01T00:00:00Z", "source_branch": "appknox-autofix/main", "sha": "s1"}
	]`
	var gotQuery, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		w.Write([]byte(mrs))
	}))
	defer srv.Close()
	gl := newGitLabClient(srv.URL, "acme/app", "tok")
	pr, open, err := gl.latestAutofixPR(context.Background(), "appknox-autofix/main", "main")
	require.NoError(t, err)
	assert.Equal(t, 3, pr.Number) // newest closed-unmerged → reopen candidate
	assert.Equal(t, 0, open)
	assert.Equal(t, "tok", gotToken)
	assert.Contains(t, gotQuery, "state=all")
	assert.Contains(t, gotQuery, "source_branch=appknox-autofix%2Fmain")
}

func TestGitLabReopenRestoresDeletedBranch(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/branches/"):
			w.WriteHeader(404)
		case r.Method == "POST" && strings.Contains(r.URL.Path, "/branches"):
			assert.Equal(t, "s3", r.URL.Query().Get("ref"))
			w.WriteHeader(201)
		case r.Method == "PUT":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "reopen", body["state_event"])
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	run := &autofixRun{ctx: context.Background(), forge: newGitLabClient(srv.URL, "acme/app", "tok"), head: "appknox-autofix/main"}
	pr := &autofixPR{Number: 3, HeadSHA: "s3"}
	assert.True(t, run.reopen(pr))
	assert.Equal(t, []string{
		"GET /projects/acme/app/repository/branches/appknox-autofix/main",
		"POST /projects/acme/app/repository/branches",
		"PUT /projects/acme/app/merge_requests/3",
	}, calls)
}

func TestGitLabReopenFailureFallsBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			w.WriteHeader(422)
			w.Write([]byte(`{"message":"state cannot be changed"}`))
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	run := &autofixRun{ctx: context.Background(), forge: newGitLabClient(srv.URL, "acme/app", "tok"), head: "appknox-autofix/main"}
	assert.False(t, run.reopen(&autofixPR{Number: 3}))
}

func TestGitLabCreateAndUpdatePR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST":
			var body map[string]interface{}
			json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "appknox-autofix/main", body["source_branch"])
			w.Write([]byte(`{"iid": 5, "web_url": "https://gitlab.com/acme/app/-/merge_requests/5", "state": "opened"}`))
		case "PUT":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "new title", body["title"])
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	gl := newGitLabClient(srv.URL, "acme/app", "tok")
	pr, err := gl.createPR(context.Background(), "appknox-autofix/main", "main", "title", "body")
	require.NoError(t, err)
	assert.Equal(t, 5, pr.Number)
	assert.Equal(t, "open", pr.State)
	require.NoError(t, gl.updatePR(context.Background(), 5, "new title", "new body"))
}
