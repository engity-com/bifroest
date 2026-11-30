package environment

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/template"
)

type dummyPolicyTestRequest struct {
	Request
	ctx                context.Context
	claims             map[string]any
	auth               authorization.Authorization
	authorizationCalls int
}

func (this *dummyPolicyTestRequest) Context() context.Context { return this.ctx }
func (this *dummyPolicyTestRequest) GetField(name string) (any, bool, error) {
	if name == "authorization" {
		return map[string]any{"idToken": this.claims}, true, nil
	}
	return nil, false, nil
}
func (this *dummyPolicyTestRequest) Authorization() authorization.Authorization {
	this.authorizationCalls++
	return this.auth
}

func TestDummyRepositoryLoginAllowed(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		claims       map[string]any
		allowed      bool
		wantErr      bool
	}{
		{name: "default", allowed: true},
		{name: "allow", policy: "true", allowed: true},
		{name: "deny", policy: "false"},
		{name: "alice", claims: map[string]any{"groups": []any{"/bifroest-ssh"}}, allowed: true},
		{name: "bob", claims: map[string]any{"groups": []any{}}},
		{name: "other parent", claims: map[string]any{"groups": []any{"/team/bifroest-ssh"}}},
		{name: "child group", claims: map[string]any{"groups": []any{"/bifroest-ssh/child"}}},
		{name: "missing claim", claims: map[string]any{}, wantErr: true},
		{name: "malformed claim", claims: map[string]any{"groups": "/bifroest-ssh"}, wantErr: true},
		{name: "template error", policy: `{{ fail "policy unavailable" }}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &configuration.EnvironmentDummy{}
			require.NoError(t, conf.SetDefaults())
			if tc.policy != "" {
				conf.LoginAllowed = template.MustNewBool(tc.policy)
			} else if tc.claims != nil {
				conf.LoginAllowed = template.MustNewBool(`{{ has "/bifroest-ssh" .authorization.idToken.groups }}`)
			}
			repo, err := NewDummyRepository(t.Context(), "test", conf, nil, nil)
			require.NoError(t, err)
			defer func() { require.NoError(t, repo.Close()) }()
			sess := &sshTestStoredSession{id: session.MustNewId()}
			req := &dummyPolicyTestRequest{
				ctx: t.Context(), claims: tc.claims,
				auth: &sshTestAuthorization{session: sess},
			}
			allowed, err := repo.WillBeAccepted(req)
			require.Equal(t, tc.wantErr, err != nil)
			require.Equal(t, tc.allowed, allowed)
			require.Zero(t, req.authorizationCalls, "admission must not access the session")

			// Ensure must enforce the policy even without a preceding admission.
			env, err := repo.Ensure(req)
			switch {
			case tc.wantErr:
				require.Error(t, err)
				require.Nil(t, env)
			case !tc.allowed:
				require.ErrorIs(t, err, ErrNotAcceptable)
				require.Nil(t, env)
			default:
				require.NoError(t, err)
				require.NotNil(t, env)
				require.Same(t, sess, env.(*dummy).session)
				require.NoError(t, env.Close())
			}
			if !tc.allowed {
				require.Zero(t, req.authorizationCalls, "denial must precede session lookup")
			}
		})
	}
}
