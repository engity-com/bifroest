package environment

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/template"
)

type cleanupKubernetesClient struct {
	*protocolKubernetesClient
	host string
}

func (c *cleanupKubernetesClient) RestConfig() *rest.Config { return &rest.Config{Host: c.host} }

func TestKubernetesCleanupUsesOnlyCreatedPod(t *testing.T) {
	ctx, cancel := newSshTestContext()
	defer cancel()
	sess := &sshTestStoredSession{id: session.MustNewId()}
	req := &sshTestTask{context: ctx, connection: &sshTestConnection{context: ctx}, authorization: &sshTestAuthorization{session: sess}}
	ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "green-ns"}}
	api := fake.NewSimpleClientset(ns)
	client := &cleanupKubernetesClient{&protocolKubernetesClient{clientSet: api}, "https://green.invalid"}
	conf := &configuration.EnvironmentKubernetes{}
	require.NoError(t, conf.SetDefaults())
	conf.Name = template.MustNewString("work")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := crypto.PublicKeyFromSdk(pub)
	require.NoError(t, err)
	repo := &KubernetesRepository{flow: "test", conf: conf, client: client, alternatives: &protocolTestAlternatives{}, imp: &protocolTestImp{key: key}}
	var created *v1.Pod
	api.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		created = action.(ktesting.CreateAction).GetObject().(*v1.Pod).DeepCopy()
		created.UID, created.ResourceVersion = "original", "87"
		return true, created, nil
	})
	api.PrependWatchReactor("pods", func(ktesting.Action) (bool, watch.Interface, error) {
		w := watch.NewRaceFreeFake()
		created.Status.Phase = v1.PodRunning
		w.Add(created)
		return true, w, nil
	})
	pod, err := repo.createPodBy(req, sess)
	require.NoError(t, err)
	raw, err := sess.EnvironmentToken(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	opts := &FindOpts{ForDisposal: true}

	for _, tc := range []struct {
		name   string
		change func(*v1.Namespace, *v1.Pod, *cleanupKubernetesClient)
	}{
		{"same address different cluster", func(n *v1.Namespace, _ *v1.Pod, _ *cleanupKubernetesClient) { n.UID = "red-ns" }},
		{"different server", func(_ *v1.Namespace, _ *v1.Pod, c *cleanupKubernetesClient) { c.host = "https://red.invalid" }},
		{"same name new pod", func(_ *v1.Namespace, p *v1.Pod, _ *cleanupKubernetesClient) { p.UID = "replacement" }},
		{"different flow", func(_ *v1.Namespace, p *v1.Pod, _ *cleanupKubernetesClient) { p.Labels[KubernetesLabelFlow] = "red" }},
		{"different session", func(_ *v1.Namespace, p *v1.Pod, _ *cleanupKubernetesClient) {
			p.Labels[KubernetesLabelSessionId] = "other"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, p, c := ns.DeepCopy(), pod.DeepCopy(), *client
			tc.change(n, p, &c)
			other := fake.NewSimpleClientset(n, p)
			c.protocolKubernetesClient = &protocolKubernetesClient{clientSet: other}
			facade := &RepositoryFacade{entries: map[configuration.FlowName]CloseableRepository{"test": &KubernetesRepository{flow: "test", client: &c, conf: conf}}}
			_, err := facade.FindBySession(ctx, sess, opts)
			require.Error(t, err)
			for _, action := range other.Actions() {
				require.Contains(t, []string{"get", "list"}, action.GetVerb())
			}
			preserved, err := sess.EnvironmentToken(ctx)
			require.NoError(t, err)
			require.Equal(t, raw, preserved)
		})
	}

	// The right cluster is temporarily unavailable. Retry with the same receipt.
	remote := fake.NewSimpleClientset(ns, pod)
	client.clientSet = remote
	facade := &RepositoryFacade{entries: map[configuration.FlowName]CloseableRepository{"test": repo}}
	matches, err := facade.SessionEnvironmentMatches(ctx, sess)
	require.NoError(t, err)
	require.True(t, matches)
	attempts := 0
	remote.PrependReactor("delete", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		attempts++
		pre := action.(ktesting.DeleteAction).GetDeleteOptions().Preconditions
		require.NotNil(t, pre)
		require.Equal(t, types.UID("original"), *pre.UID)
		require.Equal(t, "87", *pre.ResourceVersion)
		if attempts == 1 {
			return true, nil, errors.New("temporary failure")
		}
		return false, nil, nil
	})
	resource, err := facade.FindBySession(ctx, sess, opts)
	require.NoError(t, err)
	_, err = resource.Dispose(ctx)
	require.ErrorContains(t, err, "temporary failure")
	resource, err = facade.FindBySession(ctx, sess, opts)
	require.NoError(t, err)
	changed, err := resource.Dispose(ctx)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, 2, attempts)
	_, err = facade.FindBySession(ctx, sess, opts)
	require.ErrorIs(t, err, ErrNoSuchEnvironment)
}
