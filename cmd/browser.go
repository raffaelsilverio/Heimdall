package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/spf13/cobra"
)

// browserConnectionFlags are shared by every command that calls the worker.
type browserConnectionFlags struct {
	URL     string
	Timeout time.Duration
}

func (flags *browserConnectionFlags) bind(command *cobra.Command) {
	command.Flags().StringVar(&flags.URL, "url", "http://127.0.0.1:8090", "Loopback browser worker URL")
	command.Flags().DurationVar(&flags.Timeout, "timeout", browser.DefaultTimeout, "Worker request timeout")
}

// client reads the bearer token from the environment only. The token is never
// written to a flag, the database, output, or logs.
func (flags *browserConnectionFlags) client() (*browser.Client, error) {
	token := os.Getenv("HEIMDALL_BROWSER_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("HEIMDALL_BROWSER_TOKEN is required")
	}
	return browser.NewClient(browser.Config{BaseURL: flags.URL, Token: token, Timeout: flags.Timeout})
}

func newBrowserCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "browser",
		Short: "Inspect the loopback browser worker and its authorized sessions",
	}
	command.AddCommand(newBrowserHealthCommand(), newBrowserSessionCommand())
	return command
}

func newBrowserHealthCommand() *cobra.Command {
	var connection browserConnectionFlags
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "health",
		Short: "Perform the authenticated browser worker handshake",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := connection.client()
			if err != nil {
				return err
			}
			health, err := client.Health(cmd.Context())
			if err != nil {
				return err
			}
			if jsonOutput {
				encoded, err := json.MarshalIndent(health, "", "  ")
				if err != nil {
					return fmt.Errorf("encode browser worker health: %w", err)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Worker protocol: %s\nDriver: %s (%s)\nAvailable: %t\n",
				health.Version, safeSourceText(health.Driver.Name), safeSourceText(health.Driver.Browser), health.Driver.Available)
			return err
		},
	}
	connection.bind(command)
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the worker health as JSON")
	return command
}
