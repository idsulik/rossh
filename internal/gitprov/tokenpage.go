package gitprov

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/idsulik/rossh/internal/accounts"
)

// TokenType is a kind of API token a Git hosting provider issues.
type TokenType string

const (
	// TokenGitHubFineGrained is a GitHub fine-grained personal access
	// token with the account permission "Git SSH keys: read & write".
	TokenGitHubFineGrained TokenType = "github_fine_grained"
	// TokenGitHubClassic is a GitHub classic personal access token with
	// the admin:public_key scope.
	TokenGitHubClassic TokenType = "github_classic"
	// TokenGitLabPersonal is a GitLab legacy personal access token with
	// the api scope, which grants full API access. It is offered for GitLab
	// versions without fine-grained tokens.
	TokenGitLabPersonal TokenType = "gitlab_personal"
	// TokenGitLabFineGrained is a GitLab fine-grained personal access
	// token (SSH Key: create, read, delete; User: read), generally
	// available since GitLab 19.2. Groups and instances can enforce it,
	// which makes legacy tokens unusable.
	TokenGitLabFineGrained TokenType = "gitlab_fine_grained"
	// TokenBitbucketAPI is an Atlassian API token with Bitbucket scopes.
	TokenBitbucketAPI TokenType = "bitbucket_api"
)

// TokenName is the name rossh suggests for a new token. It never includes
// the user's or the machine's name.
const TokenName = "rossh"

// tokenDescription is the description rossh suggests for a new token.
const tokenDescription = "Used by rossh to list, add and remove the SSH keys of your account"

// githubTokenDays is the lifetime suggested for a GitHub fine-grained
// token, in days (GitHub accepts 1 to 366, or none).
const githubTokenDays = "90"

// BitbucketTokenPage is where Atlassian API tokens are created.
const BitbucketTokenPage = "https://id.atlassian.com/manage-profile/security/api-tokens"

// TokenTypes lists the token types of a provider, the recommended first.
func TokenTypes(p accounts.Provider) []TokenType {
	switch p {
	case accounts.GitHub:
		return []TokenType{TokenGitHubFineGrained, TokenGitHubClassic}
	case accounts.GitLab:
		return []TokenType{TokenGitLabFineGrained, TokenGitLabPersonal}
	case accounts.Bitbucket:
		return []TokenType{TokenBitbucketAPI}
	}
	return nil
}

// TokenPageURL returns the provider page where a token of type t is
// created, prefilled with rossh's name, a description and the permissions
// it needs where the provider supports that. baseURL is the account's base
// URL (GitHub Enterprise Server or self-managed GitLab; empty for the
// public service) and must pass accounts.NormalizeBaseURL. The result is
// always an https URL made of the account's own web address (or the fixed
// Atlassian address) and fixed paths and parameters; t empty means the
// provider's recommended type.
func TokenPageURL(p accounts.Provider, baseURL string, t TokenType) (string, error) {
	types := TokenTypes(p)
	if len(types) == 0 {
		return "", fmt.Errorf("%s has no token page in rossh", p.Label())
	}
	if t == "" {
		t = types[0]
	}
	ok := false
	for _, x := range types {
		ok = ok || x == t
	}
	if !ok {
		return "", fmt.Errorf("%s does not issue %q tokens", p.Label(), t)
	}
	base, err := accounts.NormalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	if p == accounts.Bitbucket {
		if base != "" {
			return "", errors.New("Bitbucket accounts use Bitbucket Cloud and take no base URL")
		}
		return BitbucketTokenPage, nil
	}
	web := webBase(p, base)
	switch t {
	case TokenGitHubFineGrained:
		return web + "/settings/personal-access-tokens/new?" + query(
			"name", TokenName,
			"description", tokenDescription,
			"expires_in", githubTokenDays,
			"keys", "write",
		), nil
	case TokenGitHubClassic:
		return web + "/settings/tokens/new?" + query(
			"description", TokenName,
			"scopes", "admin:public_key",
		), nil
	case TokenGitLabPersonal:
		return web + "/-/user_settings/personal_access_tokens?" + query(
			"name", TokenName,
			"description", tokenDescription,
			"scopes", "api",
		), nil
	case TokenGitLabFineGrained:
		// GitLab documents no way to prefill this form, so the user picks
		// the name and permissions there.
		return web + "/-/user_settings/personal_access_tokens/granular/new", nil
	}
	return "", fmt.Errorf("unsupported token type %q", t)
}

// webBase returns the web address of a GitHub or GitLab account from its
// normalized base URL.
func webBase(p accounts.Provider, base string) string {
	switch p {
	case accounts.GitHub:
		if base == "" {
			return "https://github.com"
		}
		return strings.TrimSuffix(base, "/api/v3")
	case accounts.GitLab:
		if base == "" {
			return "https://gitlab.com"
		}
		return strings.TrimSuffix(base, "/api/v4")
	}
	return base
}

// query encodes key/value pairs in the given order.
func query(kv ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(kv[i]))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(kv[i+1]))
	}
	return b.String()
}
