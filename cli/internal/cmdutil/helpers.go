package cmdutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"path"
	"runtime"
	"strings"

	"golang.org/x/term"

	"pigcloud/internal/api"
	"pigcloud/internal/config"
	"pigcloud/internal/e2ee"
	"pigcloud/internal/output"
)

func RequireLogin(exitFn func()) {
	if !config.IsLoggedIn() {
		output.PrintError("Not logged in. Run 'pigcloud login' first.")
		exitFn()
	}
}

var ErrRemoteMissing = e2ee.ErrRemoteMissing

func RefExecutor() api.Executor { return api.WaitOutRateLimits(api.NewClient()) }

func StatRemote(ctx context.Context, remotePath string) (e2ee.RemoteNode, error) {
	return e2ee.StatRemote(ctx, RefExecutor(), remotePath)
}

func IsExistingDirectory(ctx context.Context, remotePath string) (bool, error) {
	node, err := StatRemote(ctx, remotePath)
	if errors.Is(err, ErrRemoteMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return node.IsDir, nil
}

func ResolveDirID(ctx context.Context, remotePath string) (string, error) {
	return e2ee.ResolveDirID(ctx, RefExecutor(), remotePath)
}

func ResolvePath(inputPath string) string {
	inputPath = stripMSYSConversion(inputPath)
	if inputPath == "" {
		return config.GetCwd()
	}
	if inputPath == "/" {
		return "/"
	}
	if inputPath[0] == '/' {
		return path.Clean(inputPath)
	}
	return path.Clean(path.Join(config.GetCwd(), inputPath))
}

func stripMSYSConversion(p string) string {
	if runtime.GOOS != "windows" || len(p) < 3 {
		return p
	}
	if !(p[1] == ':' && (p[2] == '/' || p[2] == '\\')) {
		return p
	}
	normalized := strings.ReplaceAll(p, "\\", "/")

	exePath := os.Getenv("EXEPATH")
	if exePath != "" {
		root := strings.ReplaceAll(exePath, "\\", "/")
		root = strings.TrimSuffix(root, "/bin")
		root = strings.TrimSuffix(root, "/usr/bin")
		root = strings.TrimSuffix(root, "/")
		if strings.HasPrefix(normalized, root+"/") {
			return "/" + normalized[len(root)+1:]
		}
		if normalized == root {
			return "/"
		}
	}

	for _, marker := range []string{"/Git/", "/msys64/", "/msys32/"} {
		if _, after, ok := strings.Cut(normalized, marker); ok {
			return "/" + after
		}
	}

	return p
}

func ExecuteCommand[T any](ctx context.Context, cmd string, options map[string]string, exitFn func()) (*api.Response, T) {
	resp, err := api.NewClient().Execute(ctx, cmd, options)
	return finishCommand[T](resp, err, exitFn)
}

func ExecuteCreate[T any](ctx context.Context, cmd string, options map[string]string, remint func(map[string]string) error, exitFn func()) (*api.Response, T) {
	client := api.NewClient()
	var again func() error
	if remint != nil {
		again = func() error { return remint(options) }
	}
	resp, err := e2ee.SendCreate(func() (*api.Response, error) {
		return client.Execute(ctx, cmd, options)
	}, again)
	return finishCommand[T](resp, err, exitFn)
}

func finishCommand[T any](resp *api.Response, err error, exitFn func()) (*api.Response, T) {
	var zero T
	if err != nil {
		output.PrintErrorDetail("Request failed: "+err.Error(), errorDetail(resp, err))
		exitFn()
		return nil, zero
	}
	if !resp.Success {
		output.PrintErrorDetail(resp.Message, errorDetail(resp, nil))
		exitFn()
		return nil, zero
	}

	var payload T
	if err := json.Unmarshal(resp.Raw, &payload); err != nil {
		output.PrintError("Failed to parse response: " + err.Error())
		exitFn()
		return nil, zero
	}

	return resp, payload
}

func errorDetail(resp *api.Response, err error) output.ErrorDetail {
	var detail output.ErrorDetail
	if resp != nil {
		detail.Code = resp.ErrorCode
		detail.Class = resp.ErrorClass
		detail.Status = resp.StatusCode
		detail.MessageKey = resp.MessageKey
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Code != "" {
			detail.Code = apiErr.Code
		}
		if apiErr.Class != "" {
			detail.Class = apiErr.Class
		}
	}
	var reqErr *api.RequestError
	if errors.As(err, &reqErr) && reqErr.StatusCode != 0 {
		detail.Status = reqErr.StatusCode
	}
	return detail
}

func PrintJSONOrContinue(jsonEnabled bool, v any) bool {
	if !jsonEnabled {
		return false
	}
	jsonOut, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		output.PrintError("Failed to format JSON: " + err.Error())
		return true
	}
	fmt.Println(string(jsonOut))
	return true
}

func RenderServerDisplay(resp *api.Response) bool {
	if resp == nil || len(resp.Raw) == 0 {
		return false
	}
	var probe struct {
		Display json.RawMessage `json:"_display"`
	}
	if err := json.Unmarshal(resp.Raw, &probe); err != nil || len(probe.Display) == 0 {
		return false
	}
	var blocks []output.DisplayBlock
	if err := json.Unmarshal(probe.Display, &blocks); err != nil || len(blocks) == 0 {
		return false
	}
	if output.HasNameRefs(blocks) && !EnsureNamesReadable() {
		return true
	}
	output.RenderDisplay(os.Stdout, blocks, e2ee.DecryptE2EEName)
	return true
}

func ConfirmAction(prompt string, force bool) bool {
	answer, _ := confirm(prompt, force, false)
	return answer
}

func ConfirmActionStrict(prompt string, force bool) (answer bool, hadTerminal bool) {
	return confirm(prompt, force, true)
}

func confirm(prompt string, force, requireTTY bool) (bool, bool) {
	if force {
		return true, true
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return !requireTTY, false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", prompt)
	var response string
	fmt.Scanln(&response)
	response = strings.TrimSpace(strings.ToLower(response))
	return response == "y" || response == "yes", true
}

type PathCommand struct {
	Command string
	Path    string
	Mode    string
	Options map[string]string
	Scope   e2ee.Depth
	JSON    bool
	ExitFn  func()
}

func RunPathCommand[T any](spec PathCommand) (*api.Response, T, bool) {
	ctx, cancel := StartAuthed(spec.ExitFn)
	defer cancel()

	resolvedPath := ResolvePath(spec.Path)
	options := map[string]string{
		"source": resolvedPath,
		"mode":   spec.Mode,
	}
	maps.Copy(options, spec.Options)
	AddPathTokensFor(options, resolvedPath, spec.Scope, spec.ExitFn)
	resp, payload := ExecuteCommand[T](ctx, spec.Command, options, spec.ExitFn)
	return resp, payload, PrintJSONOrContinue(spec.JSON, payload)
}

func StartAuthed(exitFn func()) (context.Context, context.CancelFunc) {
	RequireLogin(exitFn)
	return InterruptContext()
}

func InterruptContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}
