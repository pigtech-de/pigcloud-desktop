package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"pigcloud/internal/api"
	"pigcloud/internal/cmdutil"
	"pigcloud/internal/mount"
	"pigcloud/internal/mount/cache"
	"pigcloud/internal/output"
	"pigcloud/internal/serve"

	"github.com/spf13/cobra"
)

var (
	svAddr         string
	svUser         string
	svPasswordFile string
	svNoAuth       bool
	svReadOnly     bool
	svAppendOnly   bool
	svTrash        bool
	svCacheSize    string
	svTransfers    int
)

var svCmd = &cobra.Command{
	Use:     "sv",
	GroupID: GroupTools,
	Aliases: []string{"serve"},
	Short:   "Serve a cloud folder to programs on this computer",
	Long: `Serve a PigCloud folder over a local protocol so other programs can use it.
Encryption happens in pigcloud before anything leaves this computer.

The server listens on 127.0.0.1 only and asks for a password, which it prints
at startup unless --password-file names one.

Requires unlocked encryption keys (run 'pc uk' first).`,
	Example: `pc sv restic /Backups/laptop
pc sv restic /Backups/laptop --append-only`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

var svResticCmd = &cobra.Command{
	Use:   "restic <remote-path>",
	Short: "Serve a folder as a restic REST repository",
	Long: `Serve a PigCloud folder as a restic REST backend.

Point restic at the printed rest: URL. Deletes are permanent unless --trash
sends data, index and snapshot files to the trash; locks are always deleted
permanently. --append-only refuses every delete except locks.`,
	Example: `pc sv restic /Backups/laptop
pc sv restic /Backups/laptop --append-only
pc sv restic /Backups/laptop --password-file ~/.config/pigcloud-serve-password`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		runServeRestic(args[0])
	},
}

func init() {
	svResticCmd.Flags().StringVar(&svAddr, "addr", "127.0.0.1:8484", "loopback address and port to listen on")
	svResticCmd.Flags().StringVar(&svUser, "user", "pig", "user name restic must send")
	svResticCmd.Flags().StringVar(&svPasswordFile, "password-file", "", "read the password from this file instead of generating one")
	svResticCmd.Flags().BoolVar(&svNoAuth, "no-auth", false, "accept requests without a password")
	svResticCmd.Flags().BoolVar(&svReadOnly, "read-only", false, "refuse every write and delete")
	svResticCmd.Flags().BoolVar(&svAppendOnly, "append-only", false, "refuse deletes except locks")
	svResticCmd.Flags().BoolVar(&svTrash, "trash", false, "move deleted data, index and snapshot files to the trash")
	svResticCmd.Flags().StringVar(&svCacheSize, "cache-size", "1G", "maximum local read cache size")
	svResticCmd.Flags().IntVar(&svTransfers, "transfers", 4, "parallel uploads and parallel downloads")
	svCmd.AddCommand(svResticCmd)
	rootCmd.AddCommand(svCmd)
}

func svFail(message string) {
	output.PrintError(message)
	ExitWithError()
}

func runServeRestic(remoteArg string) {
	authedCtx, cancel := cmdutil.StartAuthed(ExitWithError)
	defer cancel()
	ctx, stop := signal.NotifyContext(authedCtx, syscall.SIGTERM)
	defer stop()

	if _, err := serve.LoopbackPort(svAddr); err != nil {
		svFail(err.Error())
	}
	if svNoAuth && svPasswordFile != "" {
		svFail("--no-auth and --password-file cannot be combined")
	}
	if svTransfers < 1 {
		svFail("--transfers must be at least 1")
	}
	cacheSize, err := cache.ParseCacheSize(svCacheSize)
	if err != nil {
		svFail("Invalid --cache-size: " + err.Error())
	}
	root := strings.Trim(cmdutil.ResolvePath(remoteArg), "/")
	if root == "" {
		svFail("Serve a folder below the account root, for example /Backups/laptop")
	}

	auth := serve.Auth{User: svUser, NoAuth: svNoAuth}
	switch {
	case svNoAuth:
	case svPasswordFile != "":
		auth.Password, err = serve.ReadPasswordFile(svPasswordFile)
	default:
		auth.Password, err = serve.NewPassword()
	}
	if err != nil {
		svFail("Password: " + err.Error())
	}
	if err := auth.Validate(); err != nil {
		svFail(err.Error())
	}

	_, priv := cmdutil.GetKeyPair(ExitWithError)
	nameKey := cmdutil.GetNameKey(ExitWithError)
	parentKey := cmdutil.GetParentKey(ExitWithError)
	_, signPriv := cmdutil.GetSigningKeys(ExitWithError)

	workDir, cleanup, err := serve.NewWorkDir(filepath.Join(mount.DataDir(), "serve-cache"))
	if err != nil {
		svFail("Work folder: " + err.Error())
	}
	var readCache *serve.ReadCache
	release := func() {
		if readCache != nil {
			readCache.Close()
		}
		cleanup()
	}
	defer release()
	fail := func(message string) {
		release()
		svFail(message)
	}
	spoolDir := filepath.Join(workDir, "spool")
	if err := os.MkdirAll(spoolDir, 0700); err != nil {
		fail("Work folder: " + err.Error())
	}

	remote, err := serve.NewPigCloud(serve.PigCloudConfig{
		Client:     api.NewClient(),
		Root:       root,
		PrivateKey: priv,
		NameKey:    nameKey,
		ParentKey:  parentKey,
		SigningKey: signPriv,
		StagingDir: spoolDir,
	})
	if err != nil {
		fail(err.Error())
	}
	readCache, err = serve.NewReadCache(remote, filepath.Join(workDir, "cache"), cacheSize, svTransfers)
	if err != nil {
		fail("Read cache: " + err.Error())
	}

	handler := serve.NewRestic(remote, readCache, serve.ResticOptions{
		AppendOnly: svAppendOnly,
		ReadOnly:   svReadOnly,
		Trash:      svTrash,
		Transfers:  svTransfers,
		SpoolDir:   spoolDir,
		Logf: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+format+"\n", args...)
		},
	})

	ln, err := serve.Listen(svAddr)
	if err != nil {
		fail(err.Error())
	}
	base := "http://" + ln.Addr().String() + "/"
	repository := "rest:" + base
	info := map[string]any{"url": base, "remote": "/" + root, "repository": repository}
	if !svNoAuth {
		info["user"] = auth.User
		if svPasswordFile == "" {
			info["password"] = auth.Password
		}
	}
	if !cmdutil.PrintJSONOrContinue(GetJSONOutput(), info) {
		if svNoAuth {
			output.PrintWarning("--no-auth: any program on this computer can read and change this repository")
		}
		output.PrintSuccess("Serving /" + root + " for restic at " + base)
		fmt.Println("  Repository: " + repository)
		if !svNoAuth {
			fmt.Println("  RESTIC_REST_USERNAME=" + auth.User)
			if svPasswordFile != "" {
				fmt.Println("  RESTIC_REST_PASSWORD: the content of " + svPasswordFile)
			} else {
				fmt.Println("  RESTIC_REST_PASSWORD=" + auth.Password)
			}
		}
		fmt.Println("  Press Ctrl+C to stop.")
	}

	if err := serve.Serve(ctx, ln, serve.Protect(handler, auth)); err != nil {
		fail("Server stopped: " + err.Error())
	}
}
