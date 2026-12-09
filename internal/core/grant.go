package core

import (
	"context"
	"strings"

	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// GitHubKeys fetches the public keys GitHub publishes for login
// (https://github.com/<login>.keys, no token) and parses them for a grant.
// Keys without a comment get "<login>@github". Only the user's explicit
// request should call it: it is the one request rossh makes to GitHub
// without an account.
func (c *Core) GitHubKeys(ctx context.Context, login string) ([]rotation.GrantKey, error) {
	login = strings.TrimSpace(login)
	lines, err := gitprov.GitHubUserKeys(ctx, c.GitHTTP, c.GitHubBase, login)
	if err != nil {
		return nil, err
	}
	return rotation.ParseGrantKeys(strings.Join(lines, "\n"), login+"@github")
}

// PreviewGrant predicts what a grant would change from the probe matrix m,
// without changing anything or connecting anywhere.
func (c *Core) PreviewGrant(req rotation.GrantRequest, m probe.Matrix) (rotation.GrantPreview, error) {
	inv, err := c.Inventory()
	if err != nil {
		return rotation.GrantPreview{}, err
	}
	return c.Engine(inv).PreviewGrant(req, m)
}
