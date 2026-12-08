package helper

import (
	"fmt"
	"os"
)

// exportFileIDToGitHubEnv writes APPKNOX_FILE_ID to the GitHub Actions
// environment file (GITHUB_ENV) right after a file has been uploaded, so
// later steps in the same job see it as an env var without parsing command
// output. `appknox autofix` already falls back to APPKNOX_FILE_ID when
// --file-id is omitted (see resolveAutofixFileID), so this alone makes
// upload -> autofix work with no explicit --file-id in CI.
// It is a no-op outside GitHub Actions (GITHUB_ENV unset).
func exportFileIDToGitHubEnv(getenv func(string) string, fileID int) error {
	githubEnvPath := getenv("GITHUB_ENV")
	if githubEnvPath == "" {
		return nil
	}
	f, err := os.OpenFile(githubEnvPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("could not open GITHUB_ENV file: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "APPKNOX_FILE_ID=%d\n", fileID); err != nil {
		return fmt.Errorf("could not write APPKNOX_FILE_ID to GITHUB_ENV: %w", err)
	}
	return nil
}
