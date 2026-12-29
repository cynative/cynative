package auth

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/auth/credhelper"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/workgate"
)

// glab exec bounds. The timeout covers a network refresh; WaitDelay bounds the
// post-kill drain. Output caps bound memory from a misbehaving child.
const (
	glabExecTimeout = 30 * time.Second
	glabWaitDelay   = 5 * time.Second
	glabStdoutCap   = 64 << 10
	glabStderrCap   = 8 << 10
)

// lookGlab resolves the glab binary to an absolute path once, failing closed on a
// relative result (exec.ErrDot) so a poisoned working directory cannot supply glab.
func lookGlab() (string, error) {
	path, err := exec.LookPath("glab")
	if err != nil {
		return "", fmt.Errorf("gitlab: glab not found: %w", err)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("gitlab: refusing non-absolute glab path %q", path)
	}
	return path, nil
}

// runGlab executes the pinned glab binary with a fixed argv and curated env in a
// neutral working directory, with a nil stdin (Go connects the null device), a
// timeout, and a WaitDelay. GIT_CEILING_DIRECTORIES pins the cwd as a git-discovery
// ceiling so glab cannot resolve a repo host from an ancestor when the temp dir happens
// to sit inside a worktree (belt-and-suspenders; the explicit host env already pins the
// instance and a mismatched instance_url fails closed). Output is captured through
// bounded cap writers that drain to EOF so the child's pipe closes and Wait returns.
// Returns captured stdout, stderr, and any run error.
func runGlab(ctx context.Context, glabPath string, args, env []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, glabExecTimeout)
	defer cancel()

	dir := os.TempDir()
	env = append(env, "GIT_CEILING_DIRECTORIES="+dir)
	cmd := exec.CommandContext(ctx, glabPath, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.WaitDelay = glabWaitDelay
	out := &capWriter{max: glabStdoutCap}    //nolint:exhaustruct // buf grows.
	errOut := &capWriter{max: glabStderrCap} //nolint:exhaustruct // buf grows.
	cmd.Stdout = out
	cmd.Stderr = errOut

	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// glabConfigExists reports whether any candidate glab config.yml is present. It stats
// (never parses) so a keyring-only user (whose config.yml has host metadata but no
// token) still counts, and no credential contents are read.
func glabConfigExists() bool {
	return slices.ContainsFunc(localGlabConfigPaths(), fileExists)
}

func localGlabConfigPaths() []string {
	glabDir, _ := os.LookupEnv("GLAB_CONFIG_DIR")
	xdg, _ := os.LookupEnv("XDG_CONFIG_HOME")
	userCfg, _ := os.UserConfigDir()

	return glabConfigPaths(glabDir, xdg, userCfg, homeDirOrEmpty())
}

// glabRedact redacts a string through the response redactor (secret-shaped content ->
// placeholders) before it can enter an error surfaced to logs or the model.
func glabRedact(s string) string { return redact.New().Redact(s) }

// discoverGitLabCred resolves the credential: an env token (exec-free static), else the
// glab binary via credential-helper for the login host (GITLAB_HOST) and configured
// apiHost (GITLAB_API_HOST). Loud-vs-quiet is decided by decideGlab against an [os.Stat]
// config-presence signal.
func discoverGitLabCred(ctx context.Context, loginHost, apiHost string, gate *workgate.Gate) (glabCredential, error) {
	if envTok := gitlabEnvToken(os.LookupEnv); envTok != "" {
		return glabCredential{AccessToken: envTok}, nil //nolint:exhaustruct // env PAT.
	}
	configExists := glabConfigExists()
	glabPath, lookErr := lookGlab()
	if lookErr != nil {
		return decideGlab(loginHost, apiHost, "", false, configExists, nil, nil, nil, glabRedact)
	}
	return shellGlabHelper(gate).discover(ctx, gate, glabPath, loginHost, apiHost, configExists)
}

func shellGlabHelper(gate *workgate.Gate) *glabHelper {
	return &glabHelper{
		lock: make(credentialLock, 1),
		launch: func(ctx context.Context, path, loginHost, apiHost string) glabOutput {
			env := glabHelperEnv(os.Environ(), loginHost, apiHost)
			if gate != nil {
				env = append(env, "GIT_CEILING_DIRECTORIES="+os.TempDir())
				stdout, err := credhelper.Run(ctx, credhelper.Command{Path: path, Args: glabHelperArgs(), Env: env})
				return glabOutput{stdout: stdout, err: err}
			}
			stdout, stderr, err := runGlab(ctx, path, glabHelperArgs(), env)

			return glabOutput{stdout: stdout, stderr: stderr, err: err}
		},
	}
}

// newTokenSource builds the credential source: a static source for an env/PAT token,
// else a caching glab-helper-backed source seeded with the discovered token.
func newTokenSource(p *gitlabProvider, cred glabCredential) oauth2.TokenSource {
	if !cred.IsOAuth2 {
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: cred.AccessToken}) //nolint:exhaustruct // access.
	}
	gate := p.egress.WorkGate()
	if cred.helper == nil {
		cred.helper = shellGlabHelper(gate)
	}
	source := newGlabHelperSource(glabFetch(cred, gate), time.Now, seedToken(cred))
	source.lock = cred.helper.lock
	source.root = gate.Root()

	return source
}

// glabFetch is called with the shared helper lock held by the token source.
// The helper performs its own OAuth refresh under the process root.
func glabFetch(cred glabCredential, gate *workgate.Gate) func() (*oauth2.Token, error) {
	return func() (*oauth2.Token, error) {
		out, err := cred.helper.run(gate.Root(), gate, cred.GlabPath, cred.Host, cred.APIHost)
		if err != nil {
			return nil, err
		}

		return tokenFromHelper(cred.Host, cred.APIHost, out.stdout, out.err, glabRedact)
	}
}
