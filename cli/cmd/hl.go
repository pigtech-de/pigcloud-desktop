package cmd

import (
	"slices"
	"strings"

	"pigcloud/internal/api"
	"pigcloud/internal/cmdutil"
	"pigcloud/internal/config"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var hlVerbose bool

var hlCmd = &cobra.Command{
	Use:     "hl [command]",
	GroupID: GroupTools,
	Aliases: []string{"help"},
	Short:   "Show help for commands",
	Long:    `Display help information about PigCloud CLI commands.`,
	Run: func(cmd *cobra.Command, args []string) {
		if len(args) == 0 {
			printLocalHelp(rootCmd)
		} else {
			runHelpDetail(args[0])
		}
	},
}

func init() {
	hlCmd.Flags().BoolVarP(&hlVerbose, "verbose", "v", false, "Show detailed information including defaults and related commands")
	rootCmd.AddCommand(hlCmd)
}

func runHelpDetail(commandName string) {
	if localCmd := findLocalCommand(commandName); localCmd != nil {
		printLocalHelp(localCmd)
		return
	}
	if !config.IsLoggedIn() {
		if knownCmd := findRootCommand(commandName); knownCmd != nil {
			printLocalHelp(knownCmd)
			return
		}
	}

	ctx, cancel := cmdutil.StartAuthed(ExitWithError)
	defer cancel()
	options := map[string]string{"source": commandName}
	if hlVerbose {
		options["verbose"] = "true"
	}
	resp, payload := cmdutil.ExecuteCommand[api.HelpDetailPayload](ctx, "hl", options, ExitWithError)
	if cmdutil.PrintJSONOrContinue(GetJSONOutput(), payload) {
		return
	}
	cmdutil.RenderServerDisplay(resp)
}

func printLocalHelp(cmd *cobra.Command) {
	if !cmdutil.PrintJSONOrContinue(GetJSONOutput(), localHelpJSON(cmd)) {
		cmd.Help()
	}
}

type localHelpNode struct {
	Name     string          `json:"name"`
	Aliases  []string        `json:"aliases,omitempty"`
	Group    string          `json:"group,omitempty"`
	Short    string          `json:"short,omitempty"`
	Long     string          `json:"long,omitempty"`
	Example  string          `json:"example,omitempty"`
	Usage    string          `json:"usage"`
	Args     string          `json:"args,omitempty"`
	Flags    []localHelpFlag `json:"flags"`
	Commands []localHelpNode `json:"commands,omitempty"`
}

type localHelpFlag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Default   string `json:"default,omitempty"`
	Usage     string `json:"usage"`
}

func localHelpJSON(cmd *cobra.Command) localHelpNode {
	node := localHelpNode{
		Name:    cmd.Name(),
		Aliases: cmd.Aliases,
		Group:   groupTitle(cmd.GroupID),
		Short:   cmd.Short,
		Long:    cmd.Long,
		Example: cmd.Example,
		Usage:   cmd.UseLine(),
		Args:    argsSpec(cmd.Use),
		Flags:   []localHelpFlag{},
	}
	cmd.Flags().VisitAll(func(flag *pflag.Flag) {
		node.Flags = append(node.Flags, localHelpFlag{
			Name:      flag.Name,
			Shorthand: flag.Shorthand,
			Type:      flag.Value.Type(),
			Default:   flag.DefValue,
			Usage:     flag.Usage,
		})
	})
	for _, sub := range cmd.Commands() {
		if sub.Hidden || sub.Name() == "help" {
			continue
		}
		node.Commands = append(node.Commands, localHelpJSON(sub))
	}
	return node
}

func groupTitle(groupID string) string {
	for _, group := range rootCmd.Groups() {
		if group.ID == groupID {
			return group.Title
		}
	}
	return ""
}

func argsSpec(use string) string {
	if _, rest, ok := strings.Cut(use, " "); ok {
		return strings.TrimSpace(rest)
	}
	return ""
}

func findLocalCommand(name string) *cobra.Command {
	if !clientOnlyCommands[name] {
		return nil
	}
	return findRootCommand(name)
}

func findRootCommand(name string) *cobra.Command {
	for _, sub := range rootCmd.Commands() {
		if sub.Name() == name {
			return sub
		}
		if slices.Contains(sub.Aliases, name) {
			return sub
		}
	}
	return nil
}

var clientOnlyCommands = map[string]bool{
	"li": true, "login": true,
	"lo": true, "logout": true,
	"lk": true, "lock": true,
	"uk": true, "unlock": true,
	"cf": true, "config": true,
	"cm": true, "completion": true,
	"op": true, "open": true,
	"sh": true, "shell": true,
	"vr": true, "version": true,
	"mn": true, "mount": true,
	"di": true, "diff": true,
	"dr": true, "doctor": true,
	"vf": true, "verify": true,
	"hi": true, "welcome": true,
	"te": true, "tee": true,
	"sv": true, "serve": true,
}
