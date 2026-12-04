package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportFileIDToGitHubEnv(t *testing.T) {
	t.Run("no-op when GITHUB_ENV is unset", func(t *testing.T) {
		getenv := func(string) string { return "" }
		if err := exportFileIDToGitHubEnv(getenv, 123); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("appends APPKNOX_FILE_ID to the GITHUB_ENV file", func(t *testing.T) {
		envFile := filepath.Join(t.TempDir(), "github_env")
		if err := os.WriteFile(envFile, []byte("EXISTING=1\n"), 0644); err != nil {
			t.Fatalf("could not seed env file: %v", err)
		}
		getenv := func(key string) string {
			if key == "GITHUB_ENV" {
				return envFile
			}
			return ""
		}

		if err := exportFileIDToGitHubEnv(getenv, 456); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}

		data, err := os.ReadFile(envFile)
		if err != nil {
			t.Fatalf("could not read env file: %v", err)
		}
		contents := string(data)
		if !strings.Contains(contents, "EXISTING=1\n") {
			t.Errorf("expected existing contents to be preserved, got %q", contents)
		}
		if !strings.Contains(contents, "APPKNOX_FILE_ID=456\n") {
			t.Errorf("expected APPKNOX_FILE_ID=456 to be appended, got %q", contents)
		}
	})

	t.Run("errors when GITHUB_ENV points to a missing file", func(t *testing.T) {
		getenv := func(key string) string {
			if key == "GITHUB_ENV" {
				return filepath.Join(t.TempDir(), "does-not-exist", "github_env")
			}
			return ""
		}

		if err := exportFileIDToGitHubEnv(getenv, 789); err == nil {
			t.Fatal("expected an error, got nil")
		}
	})
}
