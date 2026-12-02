package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/cynative/cynative/internal/agent"
)

// NewRootCmd creates the root cobra.Command bound to d. The root is itself the
// run command: `cynative -p "task"` runs once, bare `cynative` opens an
// interactive session. Config is loaded in PersistentPreRunE and stored on d.
func NewRootCmd(d *deps) *cobra.Command {
	var (
		cfgFile   string
		printMode bool
		flags     researchFlags
	)

	rootCmd := &cobra.Command{ //nolint:exhaustruct // optional cobra fields intentionally omitted
		Use:          "cynative [flags] [task]",
		Short:        "Agentic Security Research",
		SilenceUsage: true,
		Args:         cobra.MaximumNArgs(1),
		Long: `Agentic security research tool that lives in your terminal.
Understands your codebase and infrastructure, identifies vulnerabilities and misconfigurations.
Reasons about exploit paths, and drafts remediations.

Run "cynative" with no arguments to start an interactive session, or pass a task
to seed it. Use -p/--print to run a single task non-interactively and exit
(pipe input with "cat file | cynative -p \"...\"").

Shell completions: "cynative completion bash|zsh|fish|powershell" prints a script
(no config required; see each subcommand's --help for install instructions).

Use "cynative doctor" to validate configuration and connector readiness without
starting a research session.`,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			// completion / __complete must work on a fresh install before any
			// config exists — same short-circuit spirit as --version/--help.
			if skipsConfigLoad(cmd) {
				return nil
			}

			return d.loadCommandConfig(cmd, cfgFile)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			// Changed, not agentName != "": `--agent=` must be an error rather
			// than reading as "no agent selected", which would silently run an
			// unframed task under an agent invocation.
			d.agentFlagChanged = cmd.Flags().Changed("agent")

			return silenceGracefulStop(cmd, d.runRoot(cmd.Context(), args, printMode, flags))
		},
	}

	rootCmd.PersistentFlags().
		StringVar(&cfgFile, "config", "", "config file (default is $HOME/.cynative/config.yaml)")
	rootCmd.Flags().
		BoolVarP(&printMode, "print", "p", false, "Run a single task non-interactively and print the result")
	rootCmd.Flags().BoolVar(&flags.autoApprove, "auto-approve", false, "Skip interactive approval for tool calls")
	rootCmd.Flags().BoolVarP(&flags.verbose, "verbose", "v", false, "Print tool call outputs to stderr")
	rootCmd.Flags().
		StringVar(&d.agentName, "agent", "", "Run a named agent file as the prompt for this run")
	// The only error is an unknown flag name, and the flag is registered
	// immediately above, so this is structurally impossible.
	_ = rootCmd.RegisterFlagCompletionFunc("agent", d.completeAgentNames)

	// Version enables cobra's built-in --version flag, which short-circuits in
	// Execute() before ValidateArgs/PersistentPreRunE — so `cynative --version`
	// prints and exits without loading config or credentials. We registered
	// --verbose/-v above, so by the time cobra's InitDefaultVersionFlag runs (at
	// Execute) the -v shorthand is taken and --version gets none (we add no -V).
	rootCmd.Version = d.version
	rootCmd.SetVersionTemplate("{{.Version}}\n")

	rootCmd.AddCommand(newDoctorCmd(d), newAgentsCmd(d), newMCPCmd(d))

	return rootCmd
}

// silenceGracefulStop suppresses Cobra's duplicate "Error: ..." line for a graceful
// operator interrupt or a no-answer stop — the agent already rendered the stop
// notice — while still returning the error so ExitCodeFor maps it (130 for the
// interrupt, 2 for no answer). Any other error prints as usual.
func silenceGracefulStop(cmd *cobra.Command, err error) error {
	if errors.Is(err, agent.ErrInterrupted) || errors.Is(err, agent.ErrNoAnswer) ||
		errors.Is(err, ErrLLMUnavailable) || errors.Is(err, ErrDoctorNotReady) {
		cmd.SilenceErrors = true
	}

	return err
}

// skipsConfigLoad reports whether cmd is under a subtree that must not read
// config or touch credentials: Cobra's completion tree (`completion` plus the
// hidden `__complete` / `__completeNoDesc` request commands), and the `agents`
// group, whose catalog inspection needs neither LLM configuration nor
// credentials and must work on a fresh install before anything is configured.
//
// The `agents` PARENT name alone covers both leaves, since this walks up
// through cmd.Parent().
func skipsConfigLoad(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "completion", agentsCmdName, cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
	}

	return false
}

// Execute wires the production dependencies and runs the root command.
func Execute() error {
	return executeCommand(os.Args[1:], newProcessDeps(), (*deps).wireCLI)
}

func executeCommand(args []string, d *deps, wireCLI func(*deps)) error {
	rootCmd := NewRootCmd(d)
	cmd, _, _ := rootCmd.Find(args)
	if cmd.Name() != mcpCommandName {
		wireCLI(d)
	}
	rootCmd.SetArgs(args)

	err := rootCmd.Execute()
	if err != nil {
		return fmt.Errorf("command execution failed: %w", err)
	}

	return nil
}

func (d *deps) loadCommandConfig(cmd *cobra.Command, path string) error {
	if cmd.Name() == mcpCommandName {
		return d.loadMCPConfig(cmd, path)
	}
	cfg, err := d.loadConfig(path)
	if err != nil {
		return err
	}
	d.cfg = cfg
	return nil
}
