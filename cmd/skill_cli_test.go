package cmd

import (
	"regexp"
	"strings"
	"testing"
)

// TestSkillCLICommandsExist checks the commands that the embedded skill tells
// agents to run: agents follow it verbatim, so a wrong name or flag stalls them.
func TestSkillCLICommandsExist(t *testing.T) {
	doc := strings.ReplaceAll(skillCLI, "\\\n", " ")
	commands := regexp.MustCompile("agent-vault (vault [^`\n]+)").FindAllStringSubmatch(doc, -1)
	if len(commands) == 0 {
		t.Fatal("no commands found in skill_cli.md")
	}
	flag := regexp.MustCompile(`(?:^|\s)--([a-z][a-z-]*)`)

	for _, match := range commands {
		line := match[1]
		var names []string
		for _, word := range strings.Fields(line) {
			if strings.HasPrefix(word, "-") || strings.HasPrefix(word, "<") {
				break
			}
			names = append(names, word)
		}

		command, rest, err := rootCmd.Find(names)
		if err != nil || len(rest) > 0 {
			t.Errorf("%q: unknown command %v (%v)", line, rest, err)
			continue
		}
		for _, name := range flag.FindAllStringSubmatch(line, -1) {
			if command.Flags().Lookup(name[1]) == nil && command.InheritedFlags().Lookup(name[1]) == nil {
				t.Errorf("%q: %q has no flag --%s", line, command.CommandPath(), name[1])
			}
		}
	}
}
