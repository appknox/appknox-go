package helper

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/appknox/appknox-go/appknox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeEvent(t *testing.T, fork bool, headRepo string) string {
	t.Helper()
	event := map[string]interface{}{"pull_request": map[string]interface{}{
		"head": map[string]interface{}{"sha": "abc123", "repo": map[string]interface{}{"full_name": headRepo, "fork": fork}},
		"base": map[string]interface{}{"repo": map[string]interface{}{"full_name": "acme/app"}},
	}}
	data, _ := json.Marshal(event)
	path := filepath.Join(t.TempDir(), "event.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func baseEnv() map[string]string {
	return map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme/app", "GITHUB_SERVER_URL": "https://github.com",
		"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "main", "GITHUB_SHA": "deadbeef",
	}
}

func TestAutofixEnvPush(t *testing.T) {
	env, err := readAutofixCIEnv(envFrom(baseEnv()))
	require.NoError(t, err)
	assert.Equal(t, "https://github.com/acme/app", env.RepoURL)
	assert.Equal(t, "main", env.BaseBranch)
	assert.Equal(t, "deadbeef", env.BaseSHA)
}

func TestAutofixEnvPullRequestUsesHeadBranchAndSHA(t *testing.T) {
	m := baseEnv()
	m["GITHUB_EVENT_NAME"] = "pull_request"
	m["GITHUB_HEAD_REF"] = "feature/x"
	m["GITHUB_EVENT_PATH"] = writeEvent(t, false, "acme/app")
	env, err := readAutofixCIEnv(envFrom(m))
	require.NoError(t, err)
	assert.Equal(t, "feature/x", env.BaseBranch)
	assert.Equal(t, "abc123", env.BaseSHA)
}

func TestAutofixEnvRefusals(t *testing.T) {
	fork := baseEnv()
	fork["GITHUB_EVENT_NAME"] = "pull_request"
	fork["GITHUB_HEAD_REF"] = "x"
	fork["GITHUB_EVENT_PATH"] = writeEvent(t, true, "evil/app")
	target := baseEnv()
	target["GITHUB_EVENT_NAME"] = "pull_request_target"
	tag := baseEnv()
	tag["GITHUB_REF_TYPE"] = "tag"
	notGH := baseEnv()
	delete(notGH, "GITHUB_ACTIONS")
	for name, m := range map[string]map[string]string{"fork": fork, "target": target, "tag": tag, "not_github": notGH} {
		_, err := readAutofixCIEnv(envFrom(m))
		assert.Error(t, err, name)
		assert.NotErrorIs(t, err, errAutofixBranchSkip, name)
	}
}

func TestAutofixEnvOwnBranchIsSkipped(t *testing.T) {
	m := baseEnv()
	m["GITHUB_REF_NAME"] = "appknox-autofix/main"
	_, err := readAutofixCIEnv(envFrom(m))
	assert.ErrorIs(t, err, errAutofixBranchSkip)
}

func baseGitLabEnv() map[string]string {
	return map[string]string{
		"GITLAB_CI": "true", "CI_PROJECT_PATH": "acme/app", "CI_SERVER_URL": "https://gitlab.com",
		"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_REF_NAME": "main", "CI_COMMIT_SHA": "deadbeef",
	}
}

func TestAutofixEnvGitLabPush(t *testing.T) {
	env, err := readAutofixCIEnv(envFrom(baseGitLabEnv()))
	require.NoError(t, err)
	assert.Equal(t, "gitlab_ci", env.Provider)
	assert.Equal(t, "https://gitlab.com/acme/app", env.RepoURL)
	assert.Equal(t, "main", env.BaseBranch)
	assert.Equal(t, "deadbeef", env.BaseSHA)
	assert.Equal(t, "oauth2", env.BasicAuthUser)
}

func TestAutofixEnvGitLabMergeRequestUsesSourceBranchAndSHA(t *testing.T) {
	m := baseGitLabEnv()
	m["CI_PIPELINE_SOURCE"] = "merge_request_event"
	m["CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"] = "feature/x"
	m["CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"] = "abc123"
	m["CI_PROJECT_ID"] = "1"
	m["CI_MERGE_REQUEST_SOURCE_PROJECT_ID"] = "1"
	env, err := readAutofixCIEnv(envFrom(m))
	require.NoError(t, err)
	assert.Equal(t, "feature/x", env.BaseBranch)
	assert.Equal(t, "abc123", env.BaseSHA)
}

func TestAutofixEnvGitLabRefusals(t *testing.T) {
	fork := baseGitLabEnv()
	fork["CI_PIPELINE_SOURCE"] = "merge_request_event"
	fork["CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"] = "x"
	fork["CI_PROJECT_ID"] = "1"
	fork["CI_MERGE_REQUEST_SOURCE_PROJECT_ID"] = "2"
	tag := baseGitLabEnv()
	tag["CI_COMMIT_TAG"] = "v1.0.0"
	notGitLab := baseGitLabEnv()
	delete(notGitLab, "GITLAB_CI")
	for name, m := range map[string]map[string]string{"fork": fork, "tag": tag, "not_gitlab": notGitLab} {
		_, err := readAutofixCIEnv(envFrom(m))
		assert.Error(t, err, name)
		assert.NotErrorIs(t, err, errAutofixBranchSkip, name)
	}
}

func TestAutofixEnvGitLabOwnBranchIsSkipped(t *testing.T) {
	m := baseGitLabEnv()
	m["CI_COMMIT_REF_NAME"] = "appknox-autofix/main"
	_, err := readAutofixCIEnv(envFrom(m))
	assert.ErrorIs(t, err, errAutofixBranchSkip)
}

func baseBitbucketEnv() map[string]string {
	return map[string]string{
		"BITBUCKET_REPO_FULL_NAME": "acme/app", "BITBUCKET_BRANCH": "main", "BITBUCKET_COMMIT": "deadbeef",
	}
}

func TestAutofixEnvBitbucketPush(t *testing.T) {
	env, err := readAutofixCIEnv(envFrom(baseBitbucketEnv()))
	require.NoError(t, err)
	assert.Equal(t, "bitbucket_pipelines", env.Provider)
	assert.Equal(t, "https://bitbucket.org/acme/app", env.RepoURL)
	assert.Equal(t, "main", env.BaseBranch)
	assert.Equal(t, "deadbeef", env.BaseSHA)
	assert.Equal(t, "x-token-auth", env.BasicAuthUser)
}

func TestAutofixEnvBitbucketPullRequestUsesPRSourceBranch(t *testing.T) {
	m := baseBitbucketEnv()
	m["BITBUCKET_PR_ID"] = "7"
	m["BITBUCKET_BRANCH"] = "feature/x" // Bitbucket sets this to the PR's source branch
	env, err := readAutofixCIEnv(envFrom(m))
	require.NoError(t, err)
	assert.Equal(t, "feature/x", env.BaseBranch)
}

func TestAutofixEnvBitbucketRefusals(t *testing.T) {
	tag := baseBitbucketEnv()
	tag["BITBUCKET_TAG"] = "v1.0.0"
	notBitbucket := baseBitbucketEnv()
	delete(notBitbucket, "BITBUCKET_COMMIT")
	for name, m := range map[string]map[string]string{"tag": tag, "not_bitbucket": notBitbucket} {
		_, err := readAutofixCIEnv(envFrom(m))
		assert.Error(t, err, name)
		assert.NotErrorIs(t, err, errAutofixBranchSkip, name)
	}
}

func TestAutofixEnvBitbucketOwnBranchIsSkipped(t *testing.T) {
	m := baseBitbucketEnv()
	m["BITBUCKET_BRANCH"] = "appknox-autofix/main"
	_, err := readAutofixCIEnv(envFrom(m))
	assert.ErrorIs(t, err, errAutofixBranchSkip)
}

func TestAPICIProvider(t *testing.T) {
	assert.Equal(t, "github_actions", apiCIProvider("github_actions"))
	assert.Equal(t, "ci_pipeline", apiCIProvider("gitlab_ci"))
	assert.Equal(t, "ci_pipeline", apiCIProvider("bitbucket_pipelines"))
}

func TestResolveFileID(t *testing.T) {
	id, err := resolveAutofixFileID(12, envFrom(map[string]string{"APPKNOX_FILE_ID": "99"}))
	require.NoError(t, err)
	assert.Equal(t, 12, id)
	id, err = resolveAutofixFileID(0, envFrom(map[string]string{"APPKNOX_FILE_ID": " 99 "}))
	require.NoError(t, err)
	assert.Equal(t, 99, id)
	_, err = resolveAutofixFileID(0, envFrom(map[string]string{}))
	assert.Equal(t, errNoFileID, err)
	_, err = resolveAutofixFileID(0, envFrom(map[string]string{"APPKNOX_FILE_ID": "abc"}))
	assert.Error(t, err)
}

func TestGlobAndPaths(t *testing.T) {
	assert.True(t, globToRegexp("**/com/acme/A.kt").MatchString("app/src/main/java/com/acme/A.kt"))
	assert.True(t, globToRegexp("**/AndroidManifest.xml").MatchString("AndroidManifest.xml"))
	assert.False(t, globToRegexp("**/A.kt").MatchString("app/B.kt"))
	assert.False(t, globToRegexp("app/*.kt").MatchString("app/x/A.kt"))
	for _, bad := range []string{"/abs/x", "./x", "../x", "a/../../x", `a\b`, "C:/x"} {
		assert.Error(t, validateRepoRelPath(bad), bad)
	}
}

func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(abs), 0o755))
		require.NoError(t, os.WriteFile(abs, []byte(content), 0o644))
	}
	return root
}

func call(id, name string, input map[string]interface{}) appknox.AutofixToolCall {
	return appknox.AutofixToolCall{ID: id, Name: name, Input: input}
}

func runTool(t *testing.T, tr *toolRunner, name string, input map[string]interface{}) appknox.AutofixToolResult {
	t.Helper()
	res := tr.run(context.Background(), []appknox.AutofixToolCall{call("t", name, input)})
	require.Len(t, res, 1)
	return res[0]
}

func fixtureRepo(t *testing.T) string {
	return writeRepo(t, map[string]string{
		"app/src/main/AndroidManifest.xml":    "<manifest>\r\n    <application android:allowBackup=\"true\">\r\n    </application>\r\n</manifest>\r\n",
		"app/src/main/java/com/acme/Login.kt": "class Login {\n    val apiKey = \"abcdef123456\"\n    fun onClick() {}\n}\n",
		"app/build.gradle":                    "android {\n    buildTypes {\n        release {\n            minifyEnabled false\n        }\n    }\n}\n",
		".github/workflows/ci.yml":            "on: push\n",
		"app/google-services.json":            "{\"key\": \"x\"}",
		"app/build/generated/Gen.kt":          "x",
	})
}

func TestToolsListAndSearch(t *testing.T) {
	tr := newToolRunner(fixtureRepo(t), "", "", "")
	files := tr.repoFiles(1000)
	assert.Contains(t, files, "app/build.gradle")
	assert.Contains(t, files, ".github/workflows/ci.yml") // listed / readable, but not writable
	assert.NotContains(t, files, "app/google-services.json")
	assert.NotContains(t, files, "app/build/generated/Gen.kt")

	res := runTool(t, tr, "list_files", map[string]interface{}{"glob": "**/*.gradle"})
	assert.True(t, res.OK)
	assert.Equal(t, "app/build.gradle", res.Output)

	res = runTool(t, tr, "search", map[string]interface{}{"pattern": `allowBackup|minifyEnabled`, "glob": ""})
	assert.True(t, res.OK)
	assert.Contains(t, res.Output, "app/src/main/AndroidManifest.xml:2:")
	assert.Contains(t, res.Output, "app/build.gradle:4:")

	res = runTool(t, tr, "search", map[string]interface{}{"pattern": "(", "glob": ""})
	assert.False(t, res.OK)
}

func TestToolsReadWholeFileWithSecretsMasked(t *testing.T) {
	tr := newToolRunner(fixtureRepo(t), "", "", "")
	res := runTool(t, tr, "read_file", map[string]interface{}{"path": "app/src/main/java/com/acme/Login.kt", "start_line": 0.0, "end_line": 0.0})
	require.True(t, res.OK)
	assert.Contains(t, res.Output, "     1| class Login {")
	assert.Contains(t, res.Output, "     4| }")
	assert.NotContains(t, res.Output, "abcdef123456")
	assert.Contains(t, res.Output, "__APPKNOX_SECRET_1__")

	res = runTool(t, tr, "read_file", map[string]interface{}{"path": "app/google-services.json"})
	assert.False(t, res.OK)
	res = runTool(t, tr, "read_file", map[string]interface{}{"path": "../outside.txt"})
	assert.False(t, res.OK)
	res = runTool(t, tr, "read_file", map[string]interface{}{"path": ".git/config"})
	assert.False(t, res.OK)
}

func TestToolsEditCreateDelete(t *testing.T) {
	root := fixtureRepo(t)
	tr := newToolRunner(root, "", "", "")

	// LF edit on a CRLF file keeps CRLF
	res := runTool(t, tr, "edit_file", map[string]interface{}{
		"path":     "app/src/main/AndroidManifest.xml",
		"old_text": "<manifest>\n    <application android:allowBackup=\"true\">",
		"new_text": "<manifest>\n    <application android:allowBackup=\"false\">",
	})
	require.True(t, res.OK, res.Output)
	data, _ := os.ReadFile(filepath.Join(root, "app/src/main/AndroidManifest.xml"))
	assert.Contains(t, string(data), "<manifest>\r\n    <application android:allowBackup=\"false\">")

	// a masked secret moved by the agent is written back with its real value
	runTool(t, tr, "read_file", map[string]interface{}{"path": "app/src/main/java/com/acme/Login.kt"})
	res = runTool(t, tr, "edit_file", map[string]interface{}{
		"path":     "app/src/main/java/com/acme/Login.kt",
		"old_text": "    val apiKey = \"__APPKNOX_SECRET_1__\"\n",
		"new_text": "    val apiKey = BuildConfig.API_KEY\n",
	})
	require.True(t, res.OK, res.Output)
	res = runTool(t, tr, "edit_file", map[string]interface{}{
		"path":     "app/build.gradle",
		"old_text": "            minifyEnabled false\n",
		"new_text": "            minifyEnabled true\n            buildConfigField \"String\", \"API_KEY\", \"\\\"__APPKNOX_SECRET_1__\\\"\"\n",
	})
	require.True(t, res.OK, res.Output)
	gradle, _ := os.ReadFile(filepath.Join(root, "app/build.gradle"))
	assert.Contains(t, string(gradle), `abcdef123456`)
	assert.Contains(t, string(gradle), "minifyEnabled true")

	// not unique / not found
	res = runTool(t, tr, "edit_file", map[string]interface{}{"path": "app/build.gradle", "old_text": "    ", "new_text": "x"})
	assert.False(t, res.OK)
	assert.Contains(t, res.Output, "occurs")
	res = runTool(t, tr, "edit_file", map[string]interface{}{"path": "app/build.gradle", "old_text": "nope", "new_text": "x"})
	assert.False(t, res.OK)

	// new file, existing file refused, delete
	res = runTool(t, tr, "create_file", map[string]interface{}{"path": "app/src/main/res/xml/network_security_config.xml", "content": "<network-security-config/>\n"})
	require.True(t, res.OK, res.Output)
	res = runTool(t, tr, "create_file", map[string]interface{}{"path": "app/build.gradle", "content": "x"})
	assert.False(t, res.OK)
	// .github/, .gitmodules and .gitattributes are read-only: a compromised
	// build script there could run with CI secrets during verify.
	res = runTool(t, tr, "delete_file", map[string]interface{}{"path": ".github/workflows/ci.yml"})
	assert.False(t, res.OK)
	res = runTool(t, tr, "create_file", map[string]interface{}{"path": ".env", "content": "x"})
	assert.False(t, res.OK)

	assert.Equal(t, []string{
		"app/build.gradle",
		"app/src/main/AndroidManifest.xml",
		"app/src/main/java/com/acme/Login.kt",
		"app/src/main/res/xml/network_security_config.xml",
	}, tr.changedFiles())
}

func TestToolsVerify(t *testing.T) {
	root := fixtureRepo(t)
	res := runTool(t, newToolRunner(root, "", "", ""), "run_verify", map[string]interface{}{})
	assert.False(t, res.OK)
	res = runTool(t, newToolRunner(root, "exit 3", "", ""), "run_verify", map[string]interface{}{})
	assert.True(t, res.OK)
	assert.Contains(t, res.Output, "verify FAILED")
	res = runTool(t, newToolRunner(root, "echo fine", "", ""), "run_verify", map[string]interface{}{})
	assert.Contains(t, res.Output, "verify passed")
}

func TestBlockedFilesNarrowedNotBroadened(t *testing.T) {
	for _, rel := range []string{".npmrc", ".netrc", ".pypirc", ".git-credentials", "infra/prod.tfvars", "secrets.yml", "credentials"} {
		assert.True(t, blockedFileRe.MatchString(rel), rel)
	}
	for _, rel := range []string{"app/secrets.ts", "app/CredentialsManager.java"} {
		assert.False(t, blockedFileRe.MatchString(rel), rel)
	}
}

func TestDotGitCheckIsCaseInsensitive(t *testing.T) {
	tr := newToolRunner(fixtureRepo(t), "", "", "")
	for _, rel := range []string{".git/config", ".Git/config", ".GIT/HEAD"} {
		res := runTool(t, tr, "read_file", map[string]interface{}{"path": rel})
		assert.False(t, res.OK, rel)
	}
}

func TestSymlinkCannotEscapeRepo(t *testing.T) {
	root := fixtureRepo(t)
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("top-secret"), 0o644))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "app", "escape.txt")))

	tr := newToolRunner(root, "", "", "")
	res := runTool(t, tr, "read_file", map[string]interface{}{"path": "app/escape.txt"})
	assert.False(t, res.OK)
	res = runTool(t, tr, "edit_file", map[string]interface{}{"path": "app/escape.txt", "old_text": "x", "new_text": "y"})
	assert.False(t, res.OK)
}

func TestWritesDeniedUnderGithubAndGitControlFiles(t *testing.T) {
	root := writeRepo(t, map[string]string{
		".github/workflows/ci.yml": "on: push\n",
		".gitmodules":              "[submodule]\n",
		".gitattributes":           "* text=auto\n",
	})
	tr := newToolRunner(root, "", "", "")
	for _, rel := range []string{".github/workflows/ci.yml", ".gitmodules", ".gitattributes"} {
		res := runTool(t, tr, "edit_file", map[string]interface{}{"path": rel, "old_text": "x", "new_text": "y"})
		assert.False(t, res.OK, rel)
		res = runTool(t, tr, "delete_file", map[string]interface{}{"path": rel})
		assert.False(t, res.OK, rel)
		// still readable
		res = runTool(t, tr, "read_file", map[string]interface{}{"path": rel})
		assert.True(t, res.OK, rel)
	}
}

func TestWriteDeniedUnderExtraBlockedPath(t *testing.T) {
	root := writeRepo(t, map[string]string{"ci/build.yml": "jobs: {}\n", "other.yml": "ok: true\n"})
	tr := newToolRunner(root, "", "", "ci/build.yml")
	res := runTool(t, tr, "edit_file", map[string]interface{}{"path": "ci/build.yml", "old_text": "x", "new_text": "y"})
	assert.False(t, res.OK)
	res = runTool(t, tr, "edit_file", map[string]interface{}{"path": "other.yml", "old_text": "ok: true", "new_text": "ok: false"})
	assert.True(t, res.OK)
}

func TestScrubbedVerifyEnvDropsSecretsAndCredentialedURLs(t *testing.T) {
	t.Setenv("CI_TOKEN", "tok")
	t.Setenv("CI_REPOSITORY_URL", "https://gitlab-ci-token:jobtoken@gitlab.example.com/acme/app.git")
	t.Setenv("SOME_OTHER_CRED_URL", "https://user:pass@example.com/x")
	t.Setenv("AUTOFIX_TEST_KEEP", "keep-me")

	env := scrubbedVerifyEnv("https://gitlab.example.com/acme/app")
	joined := strings.Join(env, "\n")
	assert.NotContains(t, joined, "jobtoken")
	assert.NotContains(t, joined, "CI_REPOSITORY_URL")
	assert.NotContains(t, joined, "user:pass")
	assert.NotContains(t, joined, "CI_TOKEN=tok")
	assert.Contains(t, joined, "AUTOFIX_TEST_KEEP=keep-me")
	assert.Contains(t, joined, "GIT_CONFIG_KEY_0=remote.origin.url")
	assert.Contains(t, joined, "GIT_CONFIG_VALUE_0=https://gitlab.example.com/acme/app")
}

func TestScrubbedVerifyEnvNoOverrideWithoutRepoURL(t *testing.T) {
	env := scrubbedVerifyEnv("")
	for _, kv := range env {
		assert.False(t, strings.HasPrefix(kv, "GIT_CONFIG_"), kv)
	}
}

func TestGitLabMergedWithNullMergedAtIsNotReopened(t *testing.T) {
	mr := &gitlabMR{IID: 3, State: "merged", MergedAt: nil, UpdatedAt: time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)}
	pr := mr.toAutofixPR()
	assert.Equal(t, "merged", pr.State)
	require.NotNil(t, pr.MergedAt)
	assert.Equal(t, mr.UpdatedAt, *pr.MergedAt)
}

// fakeForge is a minimal autofixForge for driving prepareBranch directly,
// without an HTTP server: only latestAutofixPR and reopenPR are exercised by
// TestPrepareBranchTreatsMergedStateAsFreshStart.
type fakeForge struct {
	pr           *autofixPR
	reopenCalled bool
}

func (f *fakeForge) latestAutofixPR(context.Context, string, string) (*autofixPR, int, error) {
	return f.pr, 0, nil
}
func (f *fakeForge) branchExists(context.Context, string) (bool, error) { return false, nil }
func (f *fakeForge) createBranch(context.Context, string, string) error { return nil }
func (f *fakeForge) deleteBranch(context.Context, string) error         { return nil }
func (f *fakeForge) reopenPR(context.Context, int) error {
	f.reopenCalled = true
	return nil
}
func (f *fakeForge) createPR(context.Context, string, string, string, string) (*autofixPR, error) {
	return nil, nil
}
func (f *fakeForge) updatePR(context.Context, int, string, string) error { return nil }

func TestPrepareBranchTreatsMergedStateAsFreshStart(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := writeRepo(t, map[string]string{"a.txt": "one\n"})
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "init")
	sha := git(t, dir, "rev-parse", "HEAD")

	// A merged MR with no merged_at (the GitLab quirk this guards against)
	// must not be routed through reopen(): it should look like "no PR
	// tracks this branch" and start fresh instead.
	forge := &fakeForge{pr: &autofixPR{Number: 3, State: "merged", MergedAt: nil, HeadSHA: sha}}
	run := &autofixRun{
		ctx: context.Background(), root: dir, forge: forge, head: "appknox-autofix/main",
		env: &autofixCIEnv{BaseBranch: "main", BaseSHA: sha},
	}
	require.NoError(t, run.prepareBranch())
	t.Cleanup(run.cleanup)
	assert.Nil(t, run.pr)
	assert.False(t, forge.reopenCalled)
}

func TestValidAutofixHead(t *testing.T) {
	assert.True(t, validAutofixHead("appknox-autofix/main"))
	assert.True(t, validAutofixHead("appknox-autofix/feature/x"))
	for _, bad := range []string{"main", "appknox-autofix/", "appknox-autofix/..", "appknox-autofix/-x",
		"appknox-autofix/a@{b", "appknox-autofix/a/", "appknox-autofix/a.lock", "appknox-autofix/a//b"} {
		assert.False(t, validAutofixHead(bad), bad)
	}
}

func TestToolsUnknownTool(t *testing.T) {
	res := runTool(t, newToolRunner(t.TempDir(), "", "", ""), "rm_rf", map[string]interface{}{})
	assert.False(t, res.OK)
}

func TestReadFilePaging(t *testing.T) {
	var b strings.Builder
	for i := 0; i < readPageLines+10; i++ {
		b.WriteString("x\n")
	}
	tr := newToolRunner(writeRepo(t, map[string]string{"big.txt": b.String()}), "", "", "")
	res := runTool(t, tr, "read_file", map[string]interface{}{"path": "big.txt"})
	require.True(t, res.OK)
	assert.Contains(t, res.Output, fmt.Sprintf("read from line %d", readPageLines+1))
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := (&gitRunner{dir: dir}).run(context.Background(), args...)
	require.NoError(t, err, strings.Join(args, " "))
	return out
}

func TestMergeTheirsKeepsBaseOnConflict(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := writeRepo(t, map[string]string{"a.kt": "one\ntwo\nthree\n", "b.kt": "keep\n"})
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "init")
	git(t, dir, "checkout", "-q", "-b", "fix")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.kt"), []byte("one\nFIX\nthree\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.kt"), []byte("keep-fixed\n"), 0o644))
	git(t, dir, "commit", "-q", "-am", "fix")
	git(t, dir, "checkout", "-q", "main")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.kt"), []byte("one\nBASE\nthree\n"), 0o644))
	git(t, dir, "commit", "-q", "-am", "base change")
	baseSHA := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "fix")

	conflicts, err := (&gitRunner{dir: dir}).mergeTheirs(context.Background(), baseSHA)
	require.NoError(t, err)
	assert.Equal(t, []string{"a.kt"}, conflicts)
	a, _ := os.ReadFile(filepath.Join(dir, "a.kt"))
	b, _ := os.ReadFile(filepath.Join(dir, "b.kt"))
	assert.Equal(t, "one\nBASE\nthree\n", strings.ReplaceAll(string(a), "\r\n", "\n"))
	assert.Equal(t, "keep-fixed\n", strings.ReplaceAll(string(b), "\r\n", "\n")) // non-conflict fix kept
}

func TestLatestAutofixPR(t *testing.T) {
	prs := `[
	 {"number": 3, "state": "closed", "merged_at": null, "created_at": "2026-10-03T00:00:00Z", "head": {"ref": "appknox-autofix/main", "sha": "s3"}},
	 {"number": 2, "state": "closed", "merged_at": null, "created_at": "2026-10-02T00:00:00Z", "head": {"ref": "appknox-autofix/main", "sha": "s2"}},
	 {"number": 1, "state": "closed", "merged_at": "2026-10-01T05:00:00Z", "created_at": "2026-10-01T00:00:00Z", "head": {"ref": "appknox-autofix/main", "sha": "s1"}}
	]`
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		assert.Equal(t, "Bearer tok", r.Header.Get("Authorization"))
		w.Write([]byte(prs))
	}))
	defer srv.Close()
	gh := newGitHubClient(srv.URL, "acme/app", "tok")
	pr, open, err := gh.latestAutofixPR(context.Background(), "appknox-autofix/main", "main")
	require.NoError(t, err)
	assert.Equal(t, 3, pr.Number) // newest closed-unmerged → reopen candidate
	assert.Equal(t, 0, open)
	assert.Contains(t, gotQuery, "state=all")
	assert.Contains(t, gotQuery, "head=acme%3Aappknox-autofix%2Fmain")
}

func TestReopenRestoresDeletedBranch(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/branches/"):
			w.WriteHeader(404)
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/git/refs"):
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			assert.Equal(t, "s3", body["sha"])
			w.WriteHeader(201)
		case r.Method == "PATCH":
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	run := &autofixRun{ctx: context.Background(), forge: newGitHubClient(srv.URL, "acme/app", "tok"), head: "appknox-autofix/main"}
	pr := &autofixPR{Number: 3, HeadSHA: "s3"}
	assert.True(t, run.reopen(pr))
	assert.Equal(t, []string{
		"GET /repos/acme/app/branches/appknox-autofix/main",
		"POST /repos/acme/app/git/refs",
		"PATCH /repos/acme/app/pulls/3",
	}, calls)
}

func TestReopenFailureFallsBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" {
			w.WriteHeader(422)
			w.Write([]byte(`{"message":"state cannot be changed"}`))
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	run := &autofixRun{ctx: context.Background(), forge: newGitHubClient(srv.URL, "acme/app", "tok"), head: "appknox-autofix/main"}
	assert.False(t, run.reopen(&autofixPR{Number: 3}))
}

func TestPrCreateHint(t *testing.T) {
	err := &githubAPIError{StatusCode: 403, Message: "GitHub Actions is not permitted to create or approve pull requests."}
	assert.Contains(t, prCreateHint(err), "Allow GitHub Actions")
}
