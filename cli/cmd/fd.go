package cmd

import (
	"fmt"
	"strings"

	"pigcloud/internal/api"
	"pigcloud/internal/cmdutil"
	"pigcloud/internal/completion"
	"pigcloud/internal/e2ee"
	"pigcloud/internal/output"
	"pigcloud/internal/tree"

	"github.com/spf13/cobra"
)

const (
	findMaxLimit  = 1000
	findMaxWindow = 10000
)

var (
	findType       string
	findLimit      int
	findOffset     int
	findAll        bool
	findRegex      bool
	findFixed      bool
	findIgnoreCase bool
	findFilters    sizeDateFilters
)

var findCmd = &cobra.Command{
	Use:     "fd <pattern> [path]",
	GroupID: GroupNav,
	Aliases: []string{"find"},
	Short:   "Find files by name",
	Long: `Search for files and directories matching a pattern.

By default the pattern uses glob matching:
  * matches any characters
  ? matches a single character

Use -E for regex matching or -F for literal substring matching.`,
	Example: `pc fd "*.pdf"                     # Glob: find PDF files
pc fd "report*" /docs              # Glob: search in /docs
pc fd -t d "project"               # Glob: directories only
pc fd -E "report_\d{4}" /docs      # Regex: report_2024 etc.
pc fd -Fi "readme" /               # Fixed: case-insensitive substring
pc fd "*" --larger-than 100M       # Files over 100 MB
pc fd "*.jpg" --newer-than 2026-01-01   # Recent photos`,
	Args:              cobra.RangeArgs(1, 2),
	ValidArgsFunction: completion.RemotePathCompletion,
	Run: func(cmd *cobra.Command, args []string) {
		pattern := args[0]
		searchPath := ""
		if len(args) > 1 {
			searchPath = args[1]
		}
		runFind(pattern, searchPath)
	},
}

func init() {
	rootCmd.AddCommand(findCmd)
	findCmd.Flags().StringVarP(&findType, "type", "t", "", "filter by type: f (files) or d (directories)")
	findCmd.RegisterFlagCompletionFunc("type", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"f\tFiles only", "d\tDirectories only"}, cobra.ShellCompDirectiveNoFileComp
	})
	findCmd.Flags().IntVarP(&findLimit, "limit", "n", 100, "maximum number of results")
	findCmd.Flags().IntVarP(&findOffset, "offset", "o", 0, "skip this many matches (for paging past --limit; --limit plus --offset max 10000)")
	findCmd.Flags().BoolVarP(&findAll, "all", "a", false, "include hidden files in results")
	findCmd.Flags().BoolVarP(&findRegex, "regex", "E", false, "treat pattern as regular expression")
	findCmd.Flags().BoolVarP(&findFixed, "fixed", "F", false, "treat pattern as literal substring")
	findCmd.Flags().BoolVarP(&findIgnoreCase, "ignore-case", "i", false, "case-insensitive matching")
	findFilters.register(findCmd)
	findCmd.MarkFlagsMutuallyExclusive("regex", "fixed")
}

func runFind(pattern, searchPath string) {
	ctx, cancel := cmdutil.StartAuthed(ExitWithError)
	defer cancel()

	if findOffset < 0 || min(findLimit, findMaxLimit)+findOffset > findMaxWindow {
		output.PrintError(fmt.Sprintf("--offset must be between 0 and %d minus --limit (--limit is capped at %d)", findMaxWindow, findMaxLimit))
		ExitWithError()
	}

	resolvedPath := cmdutil.ResolvePath(searchPath)
	options := map[string]string{
		"pattern": pattern,
		"source":  resolvedPath,
		"limit":   fmt.Sprintf("%d", findLimit),
	}
	if findOffset > 0 {
		options["offset"] = fmt.Sprintf("%d", findOffset)
	}
	if findType != "" {
		options["type"] = findType
	}
	if findAll {
		options["all"] = "true"
	}
	findFilters.apply(options)

	mode := cmdutil.MatchGlob
	if findRegex {
		mode = cmdutil.MatchRegex
	} else if findFixed {
		mode = cmdutil.MatchFixed
	}
	matcher, err := cmdutil.CompileMatcher(pattern, mode, findIgnoreCase)
	if err != nil {
		output.PrintError("Invalid pattern: " + err.Error())
		ExitWithError()
	}

	var built *tree.Tree
	if e2ee.HasE2EEKeys() {
		cmdutil.AddPathTokensFor(options, resolvedPath, e2ee.SelfAndParent, ExitWithError)
		built = addMatchingSubtreeScope(ctx, options, resolvedPath, findAll, func(node *tree.Node) bool {
			return node.Name != e2ee.NameUnavailable && matcher.MatchString(node.Name)
		})
	}

	_, payload := cmdutil.ExecuteCommand[api.FindPayload](ctx, "fd", options, ExitWithError)

	if !cmdutil.EnsureNamesReadable() {
		return
	}

	nameByID := make(map[string]string, len(payload.Results))
	parentByID := make(map[string]string, len(payload.Results))
	for i := range payload.Results {
		entry := &payload.Results[i]
		entry.Name = e2ee.ResolveName(entry.E2EEDisplayName, entry.Name)
		if entry.ID != "" {
			nameByID[entry.ID] = entry.Name
			parentByID[entry.ID] = entry.ParentID
		}
	}

	basePath := strings.TrimRight(strings.TrimPrefix(resolvedPath, "/"), "/")
	buildPath := func(id string) string {
		segments := []string{}
		seen := make(map[string]struct{}, 8)
		for id != "" {
			if _, loop := seen[id]; loop {
				break
			}
			seen[id] = struct{}{}
			name, ok := nameByID[id]
			if !ok {
				break
			}
			segments = append([]string{name}, segments...)
			parent, ok := parentByID[id]
			if !ok || parent == "" {
				break
			}
			id = parent
		}
		prefix := "/"
		if basePath != "" {
			prefix = "/" + basePath + "/"
		}
		return prefix + strings.Join(segments, "/")
	}
	for i := range payload.Results {
		path := ""
		if built != nil {
			path = built.PathOf(payload.Results[i].ID)
		}
		if path != "" {
			payload.Results[i].Path = "/" + path
		} else {
			payload.Results[i].Path = buildPath(payload.Results[i].ID)
		}
	}

	filtered := payload.Results[:0]
	for _, entry := range payload.Results {
		if entry.Filtered || entry.Name == e2ee.NameUnavailable {
			continue
		}
		if findType == "f" && entry.Type == "directory" {
			continue
		}
		if findType == "d" && entry.Type != "directory" {
			continue
		}
		if matcher.MatchString(entry.Name) {
			filtered = append(filtered, entry)
		}
	}
	payload.Results = filtered
	payload.Total = len(filtered)

	if cmdutil.PrintJSONOrContinue(GetJSONOutput(), payload) {
		return
	}

	if len(payload.Results) == 0 {
		output.PrintInfo("No matches found for pattern: " + pattern)
		printFindLimited(payload.Limited)
		return
	}

	table := output.Table([]string{"Name", "Path", "Type", "Size"})
	for _, entry := range payload.Results {
		name := output.FormatType(entry.Type, entry.Name)
		sizeValue := entry.Size
		if entry.PlaintextSize != nil {
			sizeValue = entry.PlaintextSize
		}
		size := output.FormatSize(sizeValue)
		table.Append([]string{name, entry.Path, entry.Type, size})
	}
	table.Render()

	fmt.Printf("\n%d results\n", len(payload.Results))
	printFindLimited(payload.Limited)
}

func printFindLimited(limited bool) {
	if limited {
		output.PrintWarning(fmt.Sprintf("Results may be incomplete: the search stopped at %d items. Narrow the pattern or path, raise --limit (max %d), or page on with --offset %d (--limit plus --offset max %d).", min(findLimit, findMaxLimit), findMaxLimit, findOffset+min(findLimit, findMaxLimit), findMaxWindow))
	}
}
