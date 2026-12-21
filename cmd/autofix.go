package cmd

import (
	"errors"
	"os"
	"strings"

	"github.com/appknox/appknox-go/helper"
	"github.com/spf13/cobra"
)

// Flag names used only by `appknox autofix`.
const (
	flagFileID    = "file-id"
	flagVerifyCmd = "verify-cmd"
)

var autofixCmd = &cobra.Command{
	Use:   "autofix",
	Short: "Fix KnoxIQ findings in the repository and open / update a pull request.",
	Long: `Applies KnoxIQ remediations to the CI branch and opens (or updates) a pull/merge request
on appknox-autofix/<branch>. Run it after "appknox cicheck" in the same pipeline,
with the file id of that upload (--file-id or APPKNOX_FILE_ID). Supports GitHub Actions,
GitLab CI and Bitbucket Pipelines. Needs CI_TOKEN: a token for the repository's host
(GitHub: contents: write, pull-requests: write; GitLab: a project/personal access token
with the api scope; Bitbucket: a repository/project access token with pull request and
repository write access).`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		opts, err := parseAutofixOptions(cmd)
		if err != nil {
			helper.PrintError(err)
			os.Exit(1)
		}
		os.Exit(helper.ProcessAutofix(opts))
	},
}

func parseAutofixOptions(cmd *cobra.Command) (helper.AutofixOptions, error) {
	fileID, _ := cmd.Flags().GetInt(flagFileID)
	threshold, _ := cmd.Flags().GetString(flagExploitLikelihoodThreshold)
	verify, _ := cmd.Flags().GetString(flagVerifyCmd)
	threshold = strings.ToLower(strings.TrimSpace(threshold))
	switch threshold {
	case "low", "medium", "high":
	default:
		return helper.AutofixOptions{}, errors.New("exploit-likelihood-threshold must be one of: low, medium, high")
	}
	// fileID == 0 (the default) means "not passed": fall back to
	// APPKNOX_FILE_ID. An explicit --file-id must be positive.
	if cmd.Flags().Changed(flagFileID) && fileID <= 0 {
		return helper.AutofixOptions{}, errors.New("file-id must be a positive integer")
	}
	return helper.AutofixOptions{
		FileID: fileID, LikelihoodThreshold: threshold, VerifyCmd: verify,
	}, nil
}

func init() {
	RootCmd.AddCommand(autofixCmd)
	autofixCmd.Flags().Int(flagFileID, 0,
		"Appknox file id of this build's upload (default: APPKNOX_FILE_ID env)")
	autofixCmd.Flags().String(flagExploitLikelihoodThreshold, "low",
		"Fix KnoxIQ findings at or above this exploit likelihood. Available options: low, medium, high")
	autofixCmd.Flags().String(flagVerifyCmd, "",
		"Optional command to verify the fixes (e.g. \"./gradlew compileDebugKotlin\"); "+
			"a failure adds a warning to the PR instead of reverting the change")
}
