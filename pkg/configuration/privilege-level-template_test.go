package configuration

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/template"
)

func TestPrivilegeLevelTemplateDefaultsAndLiterals(t *testing.T) {
	var zero PrivilegeLevelTemplate
	require.True(t, zero.IsZero())
	level, err := zero.Render(nil)
	require.NoError(t, err)
	require.Equal(t, PrivilegeLevelStandard, level)
	require.NoError(t, zero.Validate())

	for _, input := range []string{"standard", "full", " \tfull\n"} {
		value, err := NewPrivilegeLevelTemplate(input)
		require.NoError(t, err)
		require.False(t, value.IsZero())
		require.NoError(t, value.Validate())
		level, err := value.Render(nil)
		require.NoError(t, err)
		if input == "standard" {
			require.Equal(t, PrivilegeLevelStandard, level)
		} else {
			require.Equal(t, PrivilegeLevelFull, level)
		}
	}
	for _, input := range []string{"", " ", "true", "false", "1", "FULL", "unknown", "{{ if }}", "{{ unknownFunction }}"} {
		_, err := NewPrivilegeLevelTemplate(input)
		require.Error(t, err, input)
	}
	require.Panics(t, func() { MustNewPrivilegeLevelTemplate("invalid") })
}

func TestPrivilegeLevelTemplateYAMLPreservesExpression(t *testing.T) {
	for _, input := range []string{"standard", "full", `{{ if .authorized }}full{{ else }}standard{{ end }}`} {
		original := MustNewPrivilegeLevelTemplate(input)
		encoded, err := yaml.Marshal(original)
		require.NoError(t, err)
		var decoded PrivilegeLevelTemplate
		require.NoError(t, yaml.Unmarshal(encoded, &decoded))
		require.Equal(t, input, decoded.String())
		require.True(t, original.IsEqualTo(decoded))
		require.True(t, original.IsEqualTo(&decoded))
		require.False(t, original.IsEqualTo((*PrivilegeLevelTemplate)(nil)))
		require.False(t, original.IsEqualTo(nil))
		require.False(t, original.IsEqualTo(input))
	}
	for _, input := range []string{"true", "false", "1", `""`, `" "`, "unknown", "[]", "{}", `'{{ if }}'`} {
		var value PrivilegeLevelTemplate
		require.Error(t, yaml.Unmarshal([]byte(input), &value), input)
	}
	full := MustNewPrivilegeLevelTemplate("full")
	require.Error(t, full.Set("unknown"))
	require.Equal(t, "full", full.String(), "a rejected update must not overwrite the previous expression")
	invalid := PrivilegeLevelTemplate{value: template.MustNewString("invalid")}
	require.Error(t, invalid.Validate())
	_, err := invalid.MarshalText()
	require.Error(t, err)
}

func TestPrivilegeLevelTemplateEvaluatesCurrentContextAndFailsClosed(t *testing.T) {
	value := MustNewPrivilegeLevelTemplate(`{{ .authorization.level }}`)
	for _, input := range []string{"standard", "full", "invalid", "full", "", "true", "FULL", " standard ", "full\n", " \t"} {
		level, err := value.Render(map[string]any{"authorization": map[string]string{"level": input}})
		switch input {
		case "standard", " standard ":
			require.NoError(t, err)
			require.Equal(t, PrivilegeLevelStandard, level)
		case "full", "full\n":
			require.NoError(t, err)
			require.Equal(t, PrivilegeLevelFull, level)
		default:
			require.Error(t, err)
			require.Equal(t, PrivilegeLevelStandard, level, "errors must not retain an earlier full-rights result")
		}
	}
	for _, input := range []string{`{{ .missing }}`, `{{ "" }}`, `{{ if false }}full{{ end }}`, `{{ fail "unavailable policy" }}`} {
		value := MustNewPrivilegeLevelTemplate(input)
		require.NoError(t, value.Validate(), "dynamic expressions are not executed while loading configuration")
		level, err := value.Render(map[string]any{})
		require.Error(t, err)
		require.Equal(t, PrivilegeLevelStandard, level)
	}
	require.False(t, value.IsEqualTo(MustNewPrivilegeLevelTemplate("full")))
}

type privilegeLevelEvaluationContext struct {
	evaluation *template.Evaluation
}

func (this privilegeLevelEvaluationContext) TemplateEvaluation() *template.Evaluation {
	return this.evaluation
}

func TestPrivilegeLevelTemplateRespectsEvaluationScope(t *testing.T) {
	const key = "BIFROEST_TEST_PRIVILEGE_LEVEL"
	t.Setenv(key, "full")
	value := MustNewPrivilegeLevelTemplate(fmt.Sprintf(`{{ env %q }}`, key))
	for _, scope := range []*template.Evaluation{nil, {}, template.NewEvaluation(template.EvaluationSources{})} {
		level, err := value.Render(privilegeLevelEvaluationContext{evaluation: scope})
		require.Error(t, err, "an unavailable policy source must not fall back to the host environment")
		require.Equal(t, PrivilegeLevelStandard, level)
	}
	scope := template.NewEvaluation(template.EvaluationSources{
		LookupEnv: func(name string) (string, bool, error) {
			require.Equal(t, key, name)
			return "standard", true, nil
		},
	})
	level, err := value.Render(privilegeLevelEvaluationContext{evaluation: scope})
	require.NoError(t, err)
	require.Equal(t, PrivilegeLevelStandard, level)
	level, err = MustNewPrivilegeLevelTemplate("full").Render(privilegeLevelEvaluationContext{})
	require.NoError(t, err, "literal policies do not need template execution")
	require.Equal(t, PrivilegeLevelFull, level)
}

func TestPrivilegeLevelTemplateParallelContextsRemainIndependent(t *testing.T) {
	value := MustNewPrivilegeLevelTemplate(`{{ if .full }}full{{ else }}standard{{ end }}`)
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			full := i%2 == 0
			for range 5 {
				level, err := value.Render(map[string]bool{"full": full})
				require.NoError(t, err)
				require.Equal(t, full, level == PrivilegeLevelFull)
			}
		})
	}
}
