package asymptoteobserve

import (
	"strings"
	"testing"
)

func TestSkillName(t *testing.T) {
	long := strings.Repeat("a", 300)
	for name, c := range map[string]struct {
		tool  string
		input map[string]interface{}
		want  string
	}{
		"Claude Skill tool":         {"Skill", map[string]interface{}{"skill": "deploy"}, "deploy"},
		"plugin skill kept whole":   {"Skill", map[string]interface{}{"skill": " ops:deploy "}, "ops:deploy"},
		"Skill without a skill":     {"Skill", map[string]interface{}{"args": "x"}, ""},
		"Skill with a non-string":   {"Skill", map[string]interface{}{"skill": 3}, ""},
		"other tool's skill arg":    {"Bash", map[string]interface{}{"command": "ls", "skill": "deploy"}, ""},
		"Pi read of SKILL.md":       {"read", map[string]interface{}{"path": "skill://review"}, "review"},
		"Pi read of a bundled file": {"read", map[string]interface{}{"path": "skill://review/scripts/run.sh"}, "review"},
		"Pi mention marker":         {"read", map[string]interface{}{"path": "@skill://review"}, "review"},
		"Pi line selector":          {"read", map[string]interface{}{"path": "skill://review:10-20"}, "review"},
		"Pi read of a file":         {"read", map[string]interface{}{"path": "/repo/skill.md"}, ""},
		"Claude Read never a skill": {"Read", map[string]interface{}{"file_path": "skill://review"}, ""},
		"other scheme":              {"read", map[string]interface{}{"path": "local://skill.md"}, ""},
		"bounded":                   {"Skill", map[string]interface{}{"skill": long}, TruncateString(long, skillNameLimit)},
	} {
		if got := SkillName(c.tool, c.input); got != c.want {
			t.Errorf("%s: SkillName = %q, want %q", name, got, c.want)
		}
	}
}
