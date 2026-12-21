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

// bitbucketClient is a minimal Bitbucket Cloud REST API 2.0 client using the
// CI token (CI_TOKEN). It must be a repository or project access token with
// pull request and repository write scopes — not a legacy app password. The
// token never leaves the CI runner. Bitbucket Server/Data Center is out of
// scope: apiURL/repo are always Bitbucket Cloud's.
type bitbucketClient struct {
	apiURL    string
	workspace string
	repoSlug  string
	token     string
	http      *http.Client
}

type bitbucketBranchRef struct {
	Name string `json:"name"`
}

type bitbucketPR struct {
	ID    int `json:"id"`
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
	State     string    `json:"state"` // OPEN | MERGED | DECLINED | SUPERSEDED
	UpdatedOn time.Time `json:"updated_on"`
	CreatedOn time.Time `json:"created_on"`
	Source    struct {
		Branch bitbucketBranchRef `json:"branch"`
		Commit struct {
			Hash string `json:"hash"`
		} `json:"commit"`
	} `json:"source"`
}

func (pr *bitbucketPR) toAutofixPR() *autofixPR {
	state := strings.ToLower(pr.State)
	var mergedAt *time.Time
	if state == "open" {
		// leave mergedAt nil
	} else if state == "merged" {
		mergedAt = &pr.UpdatedOn
	}
	return &autofixPR{
		Number: pr.ID, HTMLURL: pr.Links.HTML.Href, State: state, MergedAt: mergedAt,
		HeadRef: pr.Source.Branch.Name, HeadSHA: pr.Source.Commit.Hash,
	}
}

type bitbucketPage struct {
	Values []bitbucketPR `json:"values"`
}

type bitbucketAPIError struct {
	StatusCode int
	Error_     struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (e *bitbucketAPIError) Error() string {
	return fmt.Sprintf("Bitbucket API %d: %s", e.StatusCode, e.Error_.Message)
}

func newBitbucketClient(apiURL, repo, token string) *bitbucketClient {
	workspace, slug, _ := strings.Cut(repo, "/")
	return &bitbucketClient{apiURL: strings.TrimRight(apiURL, "/"), workspace: workspace, repoSlug: slug,
		token: token, http: &http.Client{Timeout: 60 * time.Second}}
}

func (b *bitbucketClient) repoPath() string {
	return "/repositories/" + url.PathEscape(b.workspace) + "/" + url.PathEscape(b.repoSlug)
}

func (b *bitbucketClient) do(ctx context.Context, method, path string, body, out interface{}) (int, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.apiURL+path, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &bitbucketAPIError{StatusCode: resp.StatusCode}
		_ = json.Unmarshal(data, apiErr)
		return resp.StatusCode, apiErr
	}
	if out != nil && len(data) > 0 {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// latestAutofixPR returns the PR to use for head → base: the newest open one
// (with its open count), else the newest of any state. nil if none.
func (b *bitbucketClient) latestAutofixPR(ctx context.Context, head, base string) (*autofixPR, int, error) {
	q := fmt.Sprintf(`source.branch.name="%s" AND destination.branch.name="%s"`, head, base)
	query := url.Values{"q": {q}, "sort": {"-created_on"}, "pagelen": {"30"}}
	var page bitbucketPage
	if _, err := b.do(ctx, "GET", b.repoPath()+"/pullrequests?"+query.Encode(), nil, &page); err != nil {
		return nil, 0, err
	}
	return pickLatestBitbucketPR(page.Values)
}

// pickLatestBitbucketPR applies the same open-else-newest rule the GitHub
// and GitLab clients use, split out to keep latestAutofixPR short.
func pickLatestBitbucketPR(prs []bitbucketPR) (*autofixPR, int, error) {
	if len(prs) == 0 {
		return nil, 0, nil
	}
	sort.SliceStable(prs, func(i, j int) bool { return prs[i].CreatedOn.After(prs[j].CreatedOn) })
	openCount := 0
	var newestOpen *bitbucketPR
	for i := range prs {
		if strings.EqualFold(prs[i].State, "OPEN") {
			openCount++
			if newestOpen == nil {
				newestOpen = &prs[i]
			}
		}
	}
	if newestOpen != nil {
		return newestOpen.toAutofixPR(), openCount, nil
	}
	return prs[0].toAutofixPR(), 0, nil
}

func (b *bitbucketClient) branchExists(ctx context.Context, branch string) (bool, error) {
	status, err := b.do(ctx, "GET", b.repoPath()+"/refs/branches/"+url.PathEscape(branch), nil, nil)
	if status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

func (b *bitbucketClient) createBranch(ctx context.Context, branch, sha string) error {
	_, err := b.do(ctx, "POST", b.repoPath()+"/refs/branches",
		map[string]interface{}{"name": branch, "target": map[string]string{"hash": sha}}, nil)
	return err
}

func (b *bitbucketClient) deleteBranch(ctx context.Context, branch string) error {
	status, err := b.do(ctx, "DELETE", b.repoPath()+"/refs/branches/"+url.PathEscape(branch), nil, nil)
	if status == http.StatusNotFound {
		return nil // already gone
	}
	return err
}

// reopenPR: Bitbucket Cloud's API has no "reopen a declined PR" action
// (only decline/merge). The caller treats any reopen failure as "fall back
// to a fresh branch + new PR", which is the only option here.
func (b *bitbucketClient) reopenPR(ctx context.Context, number int) error {
	return errReopenUnsupported
}

func (b *bitbucketClient) createPR(ctx context.Context, head, base, title, body string) (*autofixPR, error) {
	var pr bitbucketPR
	_, err := b.do(ctx, "POST", b.repoPath()+"/pullrequests", map[string]interface{}{
		"title":       title,
		"description": body,
		"source":      map[string]interface{}{"branch": map[string]string{"name": head}},
		"destination": map[string]interface{}{"branch": map[string]string{"name": base}},
	}, &pr)
	if err != nil {
		return nil, err
	}
	return pr.toAutofixPR(), nil
}

func (b *bitbucketClient) updatePR(ctx context.Context, number int, title, body string) error {
	_, err := b.do(ctx, "PUT", fmt.Sprintf("%s/pullrequests/%d", b.repoPath(), number),
		map[string]string{"title": title, "description": body}, nil)
	return err
}
