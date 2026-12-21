package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// gitlabClient is a minimal GitLab REST v4 client using the CI token
// (CI_TOKEN). It must be a project or personal access token with the api
// scope — GitLab's own ephemeral CI_JOB_TOKEN cannot reliably manage merge
// requests. The token never leaves the CI runner.
type gitlabClient struct {
	apiURL string
	repo   string // URL-encodable owner/repo (project) path
	token  string
	http   *http.Client
}

type gitlabMR struct {
	IID          int        `json:"iid"`
	WebURL       string     `json:"web_url"`
	State        string     `json:"state"` // opened | closed | merged | locked
	MergedAt     *time.Time `json:"merged_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	CreatedAt    time.Time  `json:"created_at"`
	SourceBranch string     `json:"source_branch"`
	SHA          string     `json:"sha"`
}

func (mr *gitlabMR) toAutofixPR() *autofixPR {
	state := mr.State
	if state == "opened" {
		state = "open"
	}
	mergedAt := mr.MergedAt
	if state == "merged" && mergedAt == nil {
		// GitLab can return merged_at as null for some merged MRs (e.g. one
		// whose commits already existed on the target branch); fall back to
		// updated_at so prepareBranch's "MergedAt == nil → reopen" check
		// doesn't mistake a merged MR for one closed without merging.
		mergedAt = &mr.UpdatedAt
	}
	return &autofixPR{
		Number: mr.IID, HTMLURL: mr.WebURL, State: state, MergedAt: mergedAt,
		HeadRef: mr.SourceBranch, HeadSHA: mr.SHA,
	}
}

type gitlabAPIError struct {
	StatusCode int
	Message    interface{} `json:"message"`
}

func (e *gitlabAPIError) Error() string {
	return fmt.Sprintf("GitLab API %d: %v", e.StatusCode, e.Message)
}

func newGitLabClient(apiURL, repo, token string) *gitlabClient {
	return &gitlabClient{apiURL: strings.TrimRight(apiURL, "/"), repo: repo, token: token,
		http: &http.Client{Timeout: 60 * time.Second}}
}

func (g *gitlabClient) project() string { return url.PathEscape(g.repo) }

func (g *gitlabClient) do(ctx context.Context, method, path string, body, out interface{}) (int, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiURL+path, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("PRIVATE-TOKEN", g.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &gitlabAPIError{StatusCode: resp.StatusCode}
		_ = json.Unmarshal(data, apiErr)
		return resp.StatusCode, apiErr
	}
	if out != nil && len(data) > 0 {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// latestAutofixPR returns the MR to use for head → base: the newest open one
// (with its open count), else the newest of any state. nil if none.
func (g *gitlabClient) latestAutofixPR(ctx context.Context, head, base string) (*autofixPR, int, error) {
	query := url.Values{}
	query.Set("source_branch", head)
	query.Set("target_branch", base)
	query.Set("state", "all")
	query.Set("order_by", "created_at")
	query.Set("sort", "desc")
	query.Set("per_page", "30")
	var mrs []gitlabMR
	if _, err := g.do(ctx, "GET", "/projects/"+g.project()+"/merge_requests?"+query.Encode(), nil, &mrs); err != nil {
		return nil, 0, err
	}
	if len(mrs) == 0 {
		return nil, 0, nil
	}
	sort.SliceStable(mrs, func(i, j int) bool { return mrs[i].CreatedAt.After(mrs[j].CreatedAt) })
	openCount := 0
	var newestOpen *gitlabMR
	for i := range mrs {
		if mrs[i].State == "opened" {
			openCount++
			if newestOpen == nil {
				newestOpen = &mrs[i]
			}
		}
	}
	if newestOpen != nil {
		return newestOpen.toAutofixPR(), openCount, nil
	}
	return mrs[0].toAutofixPR(), 0, nil
}

func (g *gitlabClient) branchExists(ctx context.Context, branch string) (bool, error) {
	status, err := g.do(ctx, "GET",
		"/projects/"+g.project()+"/repository/branches/"+url.PathEscape(branch), nil, nil)
	if status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

func (g *gitlabClient) createBranch(ctx context.Context, branch, sha string) error {
	query := url.Values{"branch": {branch}, "ref": {sha}}
	_, err := g.do(ctx, "POST", "/projects/"+g.project()+"/repository/branches?"+query.Encode(), nil, nil)
	return err
}

func (g *gitlabClient) deleteBranch(ctx context.Context, branch string) error {
	status, err := g.do(ctx, "DELETE",
		"/projects/"+g.project()+"/repository/branches/"+url.PathEscape(branch), nil, nil)
	if status == http.StatusNotFound {
		return nil // already gone
	}
	return err
}

func (g *gitlabClient) reopenPR(ctx context.Context, number int) error {
	_, err := g.do(ctx, "PUT", fmt.Sprintf("/projects/%s/merge_requests/%d", g.project(), number),
		map[string]string{"state_event": "reopen"}, nil)
	return err
}

func (g *gitlabClient) createPR(ctx context.Context, head, base, title, body string) (*autofixPR, error) {
	var mr gitlabMR
	_, err := g.do(ctx, "POST", "/projects/"+g.project()+"/merge_requests", map[string]interface{}{
		"title": title, "source_branch": head, "target_branch": base, "description": body,
	}, &mr)
	if err != nil {
		return nil, err
	}
	return mr.toAutofixPR(), nil
}

func (g *gitlabClient) updatePR(ctx context.Context, number int, title, body string) error {
	_, err := g.do(ctx, "PUT", fmt.Sprintf("/projects/%s/merge_requests/%d", g.project(), number),
		map[string]string{"title": title, "description": body}, nil)
	return err
}
