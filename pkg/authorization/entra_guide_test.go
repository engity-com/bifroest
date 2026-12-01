package authorization

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/configuration"
)

func TestEntraSamlGuideSignedRolesAndStableSubject(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "entra-id-saml", "configuration.yaml"))
	require.NoError(t, err)
	var conf configuration.Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(string(raw)), "configuration.yaml"))
	flow := conf.Flows[0]
	auth := flow.Authorization.V.(*configuration.AuthorizationSaml)
	policy := flow.Environment.V.(*configuration.EnvironmentDummy).LoginAllowed

	// Synthetic Entra-shaped issuer and claims, not a live tenant login.
	idp := samltest.New(t)
	idp.Issuer = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/"
	idp.SSOURL = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/saml2"
	idp.WriteMetadata(t)
	auth.IDPFile = idp.MetadataFile
	verifier, err := NewSamlAuthorizer(t.Context(), flow.Name, auth)
	require.NoError(t, err)
	var stableSubject string

	for _, tc := range []struct {
		name        string
		roles       []string
		attribute   string
		subjectIDs  []string
		allowed     bool
		wantInvalid bool
	}{
		{"allowed", []string{"Bifroest.Login"}, "Roles", []string{"immutable-user-id"}, true, false},
		{"extra-roles", []string{"Bifroest.TestOnly", "Bifroest.Login"}, "Roles", []string{"immutable-user-id"}, true, false},
		{"test-only", []string{"Bifroest.TestOnly"}, "Roles", []string{"immutable-user-id"}, false, false},
		{"missing-roles", nil, "", []string{"immutable-user-id"}, false, false},
		{"wrong-attribute", []string{"Bifroest.Login"}, "urn:example:Roles", []string{"immutable-user-id"}, false, false},
		{"groups-cannot-grant-role", []string{"Bifroest.Login"}, "Groups", []string{"immutable-user-id"}, false, false},
		{"missing-subject", []string{"Bifroest.Login"}, "Roles", nil, false, true},
		{"ambiguous-subject", []string{"Bifroest.Login"}, "Roles", []string{"one", "two"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertion := idp.Assertion(auth, tc.name)
			assertion.Subject.NameID.Format = string(saml.TransientNameIDFormat)
			assertion.Subject.NameID.Value = "transient-" + tc.name
			attributes := []saml.Attribute{}
			if tc.subjectIDs != nil {
				subject := saml.Attribute{Name: "SubjectId"}
				for _, value := range tc.subjectIDs {
					subject.Values = append(subject.Values, saml.AttributeValue{Value: value})
				}
				attributes = append(attributes, subject)
			}
			if tc.attribute != "" {
				roles := saml.Attribute{Name: tc.attribute}
				for _, value := range tc.roles {
					roles.Values = append(roles.Values, saml.AttributeValue{Value: value})
				}
				attributes = append(attributes, roles)
			}
			assertion.AttributeStatements[0].Attributes = attributes
			response := idp.Response(t, auth, tc.name, assertion, true)
			if tc.name == "test-only" {
				// Changing a denied signed role to the allowed value must not
				// bypass signature validation.
				tampered := bytes.ReplaceAll(response, []byte("Bifroest.TestOnly"), []byte("Bifroest.Login"))
				_, err := verifier.VerifyResponse(t.Context(), tampered, tc.name)
				require.Error(t, err)
			}
			result, err := verifier.VerifyResponse(t.Context(), response, tc.name)
			if tc.wantInvalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "immutable-user-id", result.Identity().Principal)
			if stableSubject == "" {
				stableSubject = result.Identity().Subject
			}
			require.Equal(t, stableSubject, result.Identity().Subject, "transient NameIDs must not change the selected subject")
			allowed, err := policy.Render(map[string]any{"authorization": result})
			require.NoError(t, err)
			require.Equal(t, tc.allowed, allowed)
		})
	}
}
