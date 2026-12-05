package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/raffaelsilverio/Heimdall/internal/store"
	"github.com/spf13/cobra"
)

// browserInspectionOperation binds one snapshot endpoint to its authorization,
// client call, and printer. The command boilerplate and the shared
// authorize -> inspect -> verify -> close flow live in one place.
type browserInspectionOperation interface {
	authorize(ctx context.Context, database *store.Store, sessionID string, now time.Time) (store.BrowserAction, error)
	inspect(ctx context.Context, client *browser.Client, sessionID string) (any, string, error)
	print(cmd *cobra.Command, snapshot any, jsonOutput bool) error
}

type domInspectionOperation struct{}

func (domInspectionOperation) authorize(ctx context.Context, database *store.Store, sessionID string, now time.Time) (store.BrowserAction, error) {
	return database.AuthorizeBrowserInspection(ctx, sessionID, now)
}

func (domInspectionOperation) inspect(ctx context.Context, client *browser.Client, sessionID string) (any, string, error) {
	snapshot, err := client.Inspect(ctx, sessionID)
	return snapshot, snapshot.URL, err
}

func (domInspectionOperation) print(cmd *cobra.Command, snapshot any, jsonOutput bool) error {
	value, ok := snapshot.(browser.DOMSnapshot)
	if !ok {
		return errors.New("browser DOM inspection returned an unexpected snapshot type")
	}
	return printBrowserInspection(cmd, value, jsonOutput)
}

type javascriptInspectionOperation struct{}

func (javascriptInspectionOperation) authorize(ctx context.Context, database *store.Store, sessionID string, now time.Time) (store.BrowserAction, error) {
	return database.AuthorizeJavaScriptInspection(ctx, sessionID, now)
}

func (javascriptInspectionOperation) inspect(ctx context.Context, client *browser.Client, sessionID string) (any, string, error) {
	snapshot, err := client.InspectJavaScript(ctx, sessionID)
	return snapshot, snapshot.URL, err
}

func (javascriptInspectionOperation) print(cmd *cobra.Command, snapshot any, jsonOutput bool) error {
	value, ok := snapshot.(browser.JavaScriptSnapshot)
	if !ok {
		return errors.New("browser JavaScript inspection returned an unexpected snapshot type")
	}
	return printJavaScriptInspection(cmd, value, jsonOutput)
}

func newBrowserSessionInspectCommand() *cobra.Command {
	return newBrowserInspectionCommand(
		domInspectionOperation{},
		"inspect <session-id>",
		"Collect a secret-free DOM snapshot from an authorized session",
		"The snapshot contains only structural metadata: element counts, forms, field names/types/state, "+
			"and interactive controls. It never contains page text, control values, cookies, storage, headers, "+
			"or credentials; URLs are sanitized and every list is capped.",
		"Emit the DOM snapshot as JSON",
	)
}

func newBrowserSessionInspectJavaScriptCommand() *cobra.Command {
	return newBrowserInspectionCommand(
		javascriptInspectionOperation{},
		"inspect-js <session-id>",
		"Collect a secret-free JavaScript and storage snapshot",
		"The snapshot contains hashed uncaught-error and console-error metadata, storage keys (never values), "+
			"script sources, and the number of elements with inline handlers. Messages, stacks, storage values, "+
			"and inline script content never cross the wire.",
		"Emit the JavaScript snapshot as JSON",
	)
}

func newBrowserInspectionCommand(
	operation browserInspectionOperation,
	use, short, long, jsonUsage string,
) *cobra.Command {
	var connection browserConnectionFlags
	var jsonOutput bool
	command := &cobra.Command{
		Use:   use,
		Short: short,
		Long:  long,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withProgramStore(cmd, func(database *store.Store) error {
				return runBrowserInspection(cmd, &connection, database, operation, args[0], jsonOutput)
			})
		},
	}
	connection.bind(command)
	command.Flags().BoolVar(&jsonOutput, "json", false, jsonUsage)
	return command
}

func runBrowserInspection(
	cmd *cobra.Command,
	connection *browserConnectionFlags,
	database *store.Store,
	operation browserInspectionOperation,
	sessionID string,
	jsonOutput bool,
) error {
	authorization, err := operation.authorize(cmd.Context(), database, sessionID, time.Now().UTC())
	if err != nil {
		return err
	}
	client, err := connection.client()
	if err != nil {
		return err
	}
	snapshot, finalURL, err := operation.inspect(cmd.Context(), client, authorization.Session.ID)
	if err != nil {
		if errors.Is(err, browser.ErrEgressBlocked) {
			return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
		}
		return err
	}
	if err := authorization.VerifyBrowserActionOutcome(finalURL); err != nil {
		return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
	}
	return operation.print(cmd, snapshot, jsonOutput)
}

func printBrowserInspection(cmd *cobra.Command, snapshot browser.DOMSnapshot, jsonOutput bool) error {
	fields := 0
	for _, form := range snapshot.Forms {
		fields += len(form.Fields)
	}
	text := fmt.Sprintf("URL: %s\nElements: %d\nForms: %d\nFields: %d\nControls: %d\n",
		snapshot.URL, snapshot.Elements, len(snapshot.Forms), fields, len(snapshot.Controls))
	if snapshot.Truncated {
		text += "Truncated: true\n"
	}
	return printBrowserResult(cmd, snapshot, "browser inspection", text, jsonOutput)
}

func printJavaScriptInspection(cmd *cobra.Command, snapshot browser.JavaScriptSnapshot, jsonOutput bool) error {
	text := fmt.Sprintf(
		"URL: %s\nIssues: %d\nLocal keys: %d\nSession keys: %d\nScripts: %d\nInline handler elements: %d\n",
		snapshot.URL,
		snapshot.IssueCount,
		len(snapshot.Storage.LocalKeys),
		len(snapshot.Storage.SessionKeys),
		len(snapshot.Scripts),
		snapshot.InlineHandlerElements,
	)
	if snapshot.Truncated || snapshot.Storage.Truncated {
		text += "Truncated: true\n"
	}
	return printBrowserResult(cmd, snapshot, "browser JavaScript inspection", text, jsonOutput)
}
