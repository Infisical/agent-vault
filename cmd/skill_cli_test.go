package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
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

// TestProposalShowAsAgent runs the polling command from the skill with only the
// environment that an agent has.
func TestProposalShowAsAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/proposals/7" || r.Header.Get("X-Vault") != "team" ||
			r.Header.Get("Authorization") != "Bearer agent-token" {
			t.Errorf("unexpected request: %s %v", r.URL.Path, r.Header)
		}
		_, _ = w.Write([]byte(`{"id":7,"status":"applied","message":"Need Stripe","review_note":"",
			"services":[{"action":"set","name":"stripe","host":"api.stripe.com"}],"credentials":[],
			"reviewed_at":"2026-01-02T03:05:00Z","created_at":"2026-01-02T03:04:05Z"}`))
	}))
	defer srv.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("AGENT_VAULT_TOKEN", "agent-token")
	t.Setenv("AGENT_VAULT_ADDR", srv.URL)
	t.Setenv("AGENT_VAULT_VAULT", "team")

	var out bytes.Buffer
	proposalShowCmd.SetOut(&out)
	t.Cleanup(func() { proposalShowCmd.SetOut(nil) })
	if err := proposalShowCmd.RunE(proposalShowCmd, []string{"7"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"applied", "Need Stripe", "stripe"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}
