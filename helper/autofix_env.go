package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// AutofixBranchPrefix is reserved for autofix PR branches. Runs on such a
// branch are skipped (and pass) so autofix never loops on its own PRs.
const AutofixBranchPrefix = "appknox-autofix/"

// autofixCIEnv is the CI context. Only RepoURL, BaseBranch and the mapped
// provider (apiCIProvider) go to Mycroft; the rest stays in the CLI.
type autofixCIEnv struct {
	Provider      string // "github_actions" | "gitlab_ci" | "bitbucket_pipelines"
	ServerURL     string // e.g. https://github.com
	APIURL        string // e.g. https://api.github.com
	Repository    string // owner/repo
	RepoURL       string // e.g. https://github.com/owner/repo
	BaseBranch    string // CI branch: PR/MR source branch or pushed branch
	BaseSHA       string // commit the CI run built
	EventName     string
	BasicAuthUser string // git push basic-auth username placeholder for the token
	// ExtraBlockedWritePath is an extra CI-control file path (repo-root
	// relative) the fix agent must never write, beyond blockedWritePathRe's
	// static patterns — e.g. GitLab's CI_CONFIG_PATH, when a project points
	// its pipeline config somewhere other than .gitlab-ci.yml.
	ExtraBlockedWritePath string
}

// apiCIProvider maps the CLI's internal provider name to the value Mycroft's
// ci_provider enum accepts. GitHub Actions is the only provider Mycroft
// tracks individually today; every other supported CI collapses into the
// generic "ci_pipeline" bucket, so adding a new CI provider here never needs
// a matching Mycroft change.
func apiCIProvider(provider string) string {
	if provider == "github_actions" {
		return "github_actions"
	}
	return "ci_pipeline"
}

type githubEvent struct {
	PullRequest *struct {
		Head struct {
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
				Fork     bool   `json:"fork"`
			} `json:"repo"`
		} `json:"head"`
		Base struct {
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"base"`
	} `json:"pull_request"`
}

// errAutofixBranchSkip means "this is an autofix branch: skip and pass".
var errAutofixBranchSkip = errors.New("autofix does not work on appknox-autofix branch")

// readAutofixCIEnv detects which CI the run is on and builds its context.
// GitHub Actions, GitLab CI and Bitbucket Pipelines are each paired with
// their matching repository host, mirroring how each sets up its own PR/MR
// client (see newForgeClient).
func readAutofixCIEnv(getenv func(string) string) (*autofixCIEnv, error) {
	switch {
	case getenv("GITHUB_ACTIONS") == "true":
		return readGitHubActionsEnv(getenv)
	case getenv("GITLAB_CI") == "true":
		return readGitLabCIEnv(getenv)
	case getenv("BITBUCKET_COMMIT") != "":
		return readBitbucketPipelinesEnv(getenv)
	}
	return nil, errors.New("autofix supports GitHub Actions, GitLab CI and Bitbucket Pipelines only " +
		"(none of GITHUB_ACTIONS, GITLAB_CI, BITBUCKET_COMMIT is set)")
}

func readGitHubActionsEnv(getenv func(string) string) (*autofixCIEnv, error) {
	env := &autofixCIEnv{
		Provider:      "github_actions",
		BasicAuthUser: "x-access-token",
		ServerURL:     strings.TrimRight(firstNonEmpty(getenv("GITHUB_SERVER_URL"), "https://github.com"), "/"),
		APIURL:        strings.TrimRight(firstNonEmpty(getenv("GITHUB_API_URL"), "https://api.github.com"), "/"),
		Repository:    getenv("GITHUB_REPOSITORY"),
		EventName:     getenv("GITHUB_EVENT_NAME"),
		BaseSHA:       getenv("GITHUB_SHA"),
	}
	if env.Repository == "" || !strings.Contains(env.Repository, "/") {
		return nil, errors.New("GITHUB_REPOSITORY is not set")
	}
	env.RepoURL = env.ServerURL + "/" + env.Repository

	switch env.EventName {
	case "pull_request_target":
		return nil, errors.New("autofix refuses to run on pull_request_target events")
	case "pull_request":
		env.BaseBranch = getenv("GITHUB_HEAD_REF")
		event, err := readGitHubEvent(getenv("GITHUB_EVENT_PATH"))
		if err != nil {
			return nil, err
		}
		if event.PullRequest == nil {
			return nil, errors.New("pull_request event payload has no pull_request")
		}
		head := event.PullRequest.Head
		if head.Repo.Fork || !strings.EqualFold(head.Repo.FullName, event.PullRequest.Base.Repo.FullName) {
			return nil, errors.New("autofix refuses to run on pull requests from forks")
		}
		// The workspace is the refs/pull/N/merge commit; work on the PR
		// source branch tip that was built instead.
		env.BaseSHA = head.SHA
	default:
		if getenv("GITHUB_REF_TYPE") == "tag" {
			return nil, errors.New("autofix needs a branch build (tag builds are not supported)")
		}
		env.BaseBranch = getenv("GITHUB_REF_NAME")
	}
	if env.BaseBranch == "" {
		return nil, errors.New("could not determine the CI branch (detached HEAD?)")
	}
	if strings.HasPrefix(env.BaseBranch, AutofixBranchPrefix) {
		return env, errAutofixBranchSkip
	}
	if env.BaseSHA == "" {
		return nil, errors.New("GITHUB_SHA is not set")
	}
	return env, nil
}

// readGitLabCIEnv builds the run context from GitLab CI predefined
// variables. A merge-request pipeline resolves to the MR's source branch and
// commit; any other pipeline resolves to the branch being built.
func readGitLabCIEnv(getenv func(string) string) (*autofixCIEnv, error) {
	env := &autofixCIEnv{
		Provider:      "gitlab_ci",
		ServerURL:     strings.TrimRight(firstNonEmpty(getenv("CI_SERVER_URL"), "https://gitlab.com"), "/"),
		APIURL:        strings.TrimRight(firstNonEmpty(getenv("CI_API_V4_URL"), "https://gitlab.com/api/v4"), "/"),
		Repository:    getenv("CI_PROJECT_PATH"),
		EventName:     getenv("CI_PIPELINE_SOURCE"),
		BaseSHA:       getenv("CI_COMMIT_SHA"),
		BasicAuthUser: "oauth2",
	}
	if env.Repository == "" {
		return nil, errors.New("CI_PROJECT_PATH is not set")
	}
	env.RepoURL = env.ServerURL + "/" + env.Repository
	// A project can point its pipeline config somewhere other than the
	// default .gitlab-ci.yml (already in blockedWritePathRe); block that
	// path too. This still doesn't cover files reached only through that
	// config's own `include: local:` entries — see blockedWritePathRe.
	if path := getenv("CI_CONFIG_PATH"); path != "" && path != ".gitlab-ci.yml" {
		env.ExtraBlockedWritePath = path
	}

	if getenv("CI_COMMIT_TAG") != "" {
		return nil, errors.New("autofix needs a branch build (tag pipelines are not supported)")
	}
	if env.EventName == "merge_request_event" {
		if getenv("CI_MERGE_REQUEST_SOURCE_PROJECT_ID") != getenv("CI_PROJECT_ID") {
			return nil, errors.New("autofix refuses to run on merge requests from forks")
		}
		env.BaseBranch = getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
		env.BaseSHA = firstNonEmpty(getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"), env.BaseSHA)
	} else {
		env.BaseBranch = getenv("CI_COMMIT_REF_NAME")
	}
	if env.BaseBranch == "" {
		return nil, errors.New("could not determine the CI branch (detached HEAD?)")
	}
	if strings.HasPrefix(env.BaseBranch, AutofixBranchPrefix) {
		return env, errAutofixBranchSkip
	}
	if env.BaseSHA == "" {
		return nil, errors.New("CI_COMMIT_SHA is not set")
	}
	return env, nil
}

// readBitbucketPipelinesEnv builds the run context from Bitbucket Pipelines
// variables. Bitbucket Cloud only: there is no env var carrying the server
// or API base URL, so both are hardcoded the same way the GitHub reader
// hardcodes github.com/api.github.com as defaults.
//
// Unlike GitHub Actions, a pull request from a fork runs under the fork's
// own Bitbucket Pipelines, never injected into the upstream repo's run, so
// there is no equivalent fork check to make here.
func readBitbucketPipelinesEnv(getenv func(string) string) (*autofixCIEnv, error) {
	env := &autofixCIEnv{
		Provider:      "bitbucket_pipelines",
		ServerURL:     "https://bitbucket.org",
		APIURL:        "https://api.bitbucket.org/2.0",
		Repository:    getenv("BITBUCKET_REPO_FULL_NAME"),
		EventName:     firstNonEmpty(getenv("BITBUCKET_PR_ID"), "push"),
		BaseBranch:    getenv("BITBUCKET_BRANCH"),
		BaseSHA:       getenv("BITBUCKET_COMMIT"),
		BasicAuthUser: "x-token-auth",
	}
	if env.Repository == "" {
		return nil, errors.New("BITBUCKET_REPO_FULL_NAME is not set")
	}
	env.RepoURL = env.ServerURL + "/" + env.Repository

	if getenv("BITBUCKET_TAG") != "" {
		return nil, errors.New("autofix needs a branch build (tag pipelines are not supported)")
	}
	if env.BaseBranch == "" {
		return nil, errors.New("could not determine the CI branch (BITBUCKET_BRANCH is not set)")
	}
	if strings.HasPrefix(env.BaseBranch, AutofixBranchPrefix) {
		return env, errAutofixBranchSkip
	}
	if env.BaseSHA == "" {
		return nil, errors.New("BITBUCKET_COMMIT is not set")
	}
	return env, nil
}

func readGitHubEvent(path string) (*githubEvent, error) {
	if path == "" {
		return nil, errors.New("GITHUB_EVENT_PATH is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read GitHub event payload: %w", err)
	}
	var event githubEvent
	if err := json.Unmarshal(data, &event); err != nil {
		return nil, fmt.Errorf("could not parse GitHub event payload: %w", err)
	}
	return &event, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
