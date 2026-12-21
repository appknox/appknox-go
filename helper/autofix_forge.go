package helper

import (
	"context"
	"fmt"
	"time"
)

// autofixPR is the host-neutral shape of a pull/merge request, translated
// from whichever forge's API responded (GitHub pull request, GitLab merge
// request, Bitbucket pull request).
type autofixPR struct {
	Number   int
	HTMLURL  string
	State    string // "open", "closed" or "merged" (forge-neutral)
	MergedAt *time.Time
	HeadRef  string
	HeadSHA  string
}

// autofixForge is the pull/merge-request API of the repository's host. Each
// implementation authenticates with CI_TOKEN and never sends it to Appknox.
type autofixForge interface {
	// latestAutofixPR returns the PR to use for head → base: the newest open
	// one (with its open count), else the newest of any state. nil if none.
	latestAutofixPR(ctx context.Context, head, base string) (*autofixPR, int, error)
	branchExists(ctx context.Context, branch string) (bool, error)
	createBranch(ctx context.Context, branch, sha string) error
	deleteBranch(ctx context.Context, branch string) error
	// reopenPR reopens a closed-without-merge PR. A forge that cannot reopen
	// one (Bitbucket) always errors here: the caller falls back to opening a
	// fresh PR on a fresh branch.
	reopenPR(ctx context.Context, number int) error
	createPR(ctx context.Context, head, base, title, body string) (*autofixPR, error)
	updatePR(ctx context.Context, number int, title, body string) error
}

// newForgeClient builds the forge client for env.Provider.
func newForgeClient(env *autofixCIEnv, token string) autofixForge {
	switch env.Provider {
	case "gitlab_ci":
		return newGitLabClient(env.APIURL, env.Repository, token)
	case "bitbucket_pipelines":
		return newBitbucketClient(env.APIURL, env.Repository, token)
	default:
		return newGitHubClient(env.APIURL, env.Repository, token)
	}
}

// errReopenUnsupported: the forge has no API to reopen a closed PR.
var errReopenUnsupported = fmt.Errorf("reopening a closed pull request is not supported on this host")
