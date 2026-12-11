package cmd

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"pigcloud/internal/cmdutil"
	"pigcloud/internal/e2ee"
	"pigcloud/internal/output"
)

type addRefsFunc func(ctx context.Context, options map[string]string, resolvedSource, destDir, landed string, parentKey []byte) func(map[string]string) error

func resolveWriteEnds(ctx context.Context, resolvedSource, destDir string, parentKey []byte) (e2ee.RemoteNode, string, bool) {
	if parentKey == nil {
		return e2ee.RemoteNode{}, "", false
	}
	source, err := cmdutil.StatRemote(ctx, resolvedSource)
	if errors.Is(err, cmdutil.ErrRemoteMissing) {
		err = fmt.Errorf("not found: %s", resolvedSource)
	}
	if err != nil {
		refuseWrite(err)
		return e2ee.RemoteNode{}, "", false
	}
	destID, err := cmdutil.ResolveDirID(ctx, destDir)
	if err != nil {
		refuseWrite(err)
		return e2ee.RemoteNode{}, "", false
	}
	return source, destID, true
}

func relocate[T any](command, source, target string, dry bool, addRefs addRefsFunc, done func(ctx context.Context, landed string, payload T)) {
	ctx, cancel := cmdutil.StartAuthed(ExitWithError)
	defer cancel()

	resolvedSource := cmdutil.ResolvePath(source)
	landed := cmdutil.ResolvePath(target)
	destDir := path.Dir(landed)
	isDir, err := cmdutil.IsExistingDirectory(ctx, landed)
	if err != nil {
		output.PrintError("Could not check " + target + ": " + err.Error())
		ExitWithError()
	}
	if isDir || strings.HasSuffix(target, "/") {
		destDir = landed
		landed = strings.TrimRight(landed, "/") + "/" + filepath.Base(resolvedSource)
	}

	options := map[string]string{"source": resolvedSource, "target": landed}
	if dry {
		options["dry-run"] = "true"
	}
	fullPath, baseName := e2ee.ResolveAndBaseName(landed)
	cmdutil.AddE2eeNameFields(options, baseName, fullPath, ExitWithError)
	var remint func(map[string]string) error
	if !dry {
		remint = addRefs(ctx, options, resolvedSource, destDir, landed, writerParentKey())
	}
	cmdutil.AddPathTokensForAll(options, []string{resolvedSource, landed}, e2ee.SelfAndParent, ExitWithError)

	_, payload := cmdutil.ExecuteCreate[T](ctx, command, options, remint, ExitWithError)
	if cmdutil.PrintJSONOrContinue(GetJSONOutput(), payload) {
		return
	}
	done(ctx, landed, payload)
}
