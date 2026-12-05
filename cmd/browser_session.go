package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/raffaelsilverio/Heimdall/internal/store"
	"github.com/spf13/cobra"
)

type browserSessionView struct {
	SessionID      string     `json:"session_id"`
	ProgramID      string     `json:"program_id"`
	TestAccountID  string     `json:"test_account_id"`
	ScopeHash      string     `json:"scope_hash"`
	PolicyRevision int64      `json:"policy_revision"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
}

func browserSessionViewFrom(session store.BrowserSession) browserSessionView {
	view := browserSessionView{
		SessionID:      session.ID,
		ProgramID:      session.ProgramID,
		TestAccountID:  session.TestAccountID,
		ScopeHash:      session.ScopeHash,
		PolicyRevision: session.PolicyRevision,
		Status:         session.Status,
		CreatedAt:      session.CreatedAt,
	}
	if !session.ClosedAt.IsZero() {
		closedAt := session.ClosedAt
		view.ClosedAt = &closedAt
	}
	return view
}

func newBrowserSessionCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "session",
		Short: "Open, list, or close authorized browser sessions",
		Long: "Browser sessions are opened only for an active, unexpired program and a registered, " +
			"authorized test account admitted by the program's data-access policy. The global kill " +
			"switch blocks opening; closing is always allowed.",
	}
	command.AddCommand(
		newBrowserSessionOpenCommand(),
		newBrowserSessionListCommand(),
		newBrowserSessionNavigateCommand(),
		newBrowserSessionActCommand(),
		newBrowserSessionInspectCommand(),
		newBrowserSessionCloseCommand(),
	)
	return command
}

func newBrowserSessionOpenCommand() *cobra.Command {
	var connection browserConnectionFlags
	var programID, accountID string
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "open",
		Short: "Open one isolated session for an authorized test account",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withProgramStore(cmd, func(database *store.Store) error {
				now := time.Now().UTC()
				authorization, err := database.AuthorizeBrowserSession(cmd.Context(), programID, accountID, now)
				if err != nil {
					return err
				}
				client, err := connection.client()
				if err != nil {
					return err
				}
				session, err := client.OpenSession(cmd.Context(), browser.SessionRequest{
					ProgramID:      authorization.Program.ID,
					TestAccountID:  authorization.Account.ID,
					ScopeHash:      authorization.Program.ScopeHash,
					PolicyRevision: authorization.BrowserSessionPolicyRevision(),
					Profile:        authorization.Profile,
					Egress:         authorization.Program.Scope,
				})
				if err != nil {
					return err
				}
				recorded, err := database.RecordBrowserSession(cmd.Context(), store.BrowserSession{
					ID:             session.ID,
					ProgramID:      session.ProgramID,
					TestAccountID:  session.TestAccountID,
					ScopeHash:      session.ScopeHash,
					PolicyRevision: session.PolicyRevision,
					CreatedAt:      session.CreatedAt,
				}, now)
				if err != nil {
					closeErr := client.CloseSession(cmd.Context(), session.ID)
					if closeErr != nil {
						return fmt.Errorf("record browser session; worker cleanup also failed for %s: %w", session.ID, errors.Join(err, closeErr))
					}
					return fmt.Errorf("record browser session; worker session %s was closed: %w", session.ID, err)
				}
				return printBrowserSession(cmd, browserSessionViewFrom(recorded), jsonOutput)
			})
		},
	}
	connection.bind(command)
	command.Flags().StringVar(&programID, "program", "", "Program id with an active, unexpired authorization")
	command.Flags().StringVar(&accountID, "account", "", "Registered authorized test account id")
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the browser session as JSON")
	_ = command.MarkFlagRequired("program")
	_ = command.MarkFlagRequired("account")
	return command
}

func newBrowserSessionListCommand() *cobra.Command {
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "list [program-id]",
		Short: "List recorded browser sessions",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			programID := ""
			if len(args) == 1 {
				programID = args[0]
			}
			return withProgramStore(cmd, func(database *store.Store) error {
				sessions, err := database.ListBrowserSessions(cmd.Context(), programID)
				if err != nil {
					return err
				}
				return printBrowserSessionList(cmd, sessions, jsonOutput)
			})
		},
	}
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the browser sessions as JSON")
	return command
}

func printBrowserSessionList(cmd *cobra.Command, sessions []store.BrowserSession, jsonOutput bool) error {
	if jsonOutput {
		views := make([]browserSessionView, 0, len(sessions))
		for _, session := range sessions {
			views = append(views, browserSessionViewFrom(session))
		}
		encoded, err := json.MarshalIndent(views, "", "  ")
		if err != nil {
			return fmt.Errorf("encode browser sessions: %w", err)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
		return err
	}
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(writer, "SESSION\tSTATUS\tPROGRAM\tACCOUNT\tPOLICY\tCREATED"); err != nil {
		return err
	}
	for _, session := range sessions {
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d\t%s\n", session.ID,
			session.Status, session.ProgramID, session.TestAccountID, session.PolicyRevision,
			session.CreatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func newBrowserSessionNavigateCommand() *cobra.Command {
	var connection browserConnectionFlags
	var target string
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "navigate <session-id>",
		Short: "Navigate an authorized session to a URL inside the program scope",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withProgramStore(cmd, func(database *store.Store) error {
				authorization, err := database.AuthorizeBrowserNavigation(cmd.Context(), args[0], target, time.Now().UTC())
				if err != nil {
					return err
				}
				client, err := connection.client()
				if err != nil {
					return err
				}
				navigation, err := client.Navigate(cmd.Context(), authorization.Session.ID, target)
				if err != nil {
					if errors.Is(err, browser.ErrEgressBlocked) {
						return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
					}
					return err
				}
				if err := authorization.VerifyBrowserNavigationOutcome(navigation.URL); err != nil {
					return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
				}
				return printBrowserNavigation(cmd, navigation, jsonOutput)
			})
		},
	}
	connection.bind(command)
	command.Flags().StringVar(&target, "target", "", "Absolute http(s) URL inside the program's active scope")
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the navigation outcome as JSON")
	_ = command.MarkFlagRequired("target")
	return command
}

func newBrowserSessionActCommand() *cobra.Command {
	var connection browserConnectionFlags
	var actionKind, selector, value string
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "act <session-id>",
		Short: "Click, fill, or submit an element in an authorized session",
		Long: "The interaction runs on the session's current page after the full session chain is " +
			"revalidated. The worker enforces its egress guard on the current page and on any " +
			"navigation the action triggers; a fill value is sent to the browser only and is never " +
			"printed or persisted.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			action, err := browserActionFromFlags(cmd, actionKind, selector, value)
			if err != nil {
				return err
			}
			return withProgramStore(cmd, func(database *store.Store) error {
				authorization, err := database.AuthorizeBrowserAction(cmd.Context(), args[0], time.Now().UTC())
				if err != nil {
					return err
				}
				client, err := connection.client()
				if err != nil {
					return err
				}
				outcome, err := client.Act(cmd.Context(), authorization.Session.ID, action)
				if err != nil {
					if errors.Is(err, browser.ErrEgressBlocked) {
						return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
					}
					return err
				}
				if err := authorization.VerifyBrowserActionOutcome(outcome.URL); err != nil {
					return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
				}
				return printBrowserAction(cmd, outcome, jsonOutput)
			})
		},
	}
	connection.bind(command)
	command.Flags().StringVar(&actionKind, "action", "", "Interaction to perform: click, fill, or submit")
	command.Flags().StringVar(&selector, "selector", "", "CSS selector for the target element")
	command.Flags().StringVar(&value, "value", "", "Text to type; required for fill and invalid otherwise")
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the action outcome as JSON")
	_ = command.MarkFlagRequired("action")
	_ = command.MarkFlagRequired("selector")
	return command
}

func browserActionFromFlags(cmd *cobra.Command, kind, selector, value string) (browser.ActionRequest, error) {
	action := browser.ActionRequest{Action: kind, Selector: selector}
	switch kind {
	case browser.ActionFill:
		if !cmd.Flags().Changed("value") {
			return browser.ActionRequest{}, errors.New("--value is required for fill")
		}
		action.Value = value
	case browser.ActionClick, browser.ActionSubmit:
		if cmd.Flags().Changed("value") {
			return browser.ActionRequest{}, errors.New("--value is only valid for fill")
		}
	default:
		return browser.ActionRequest{}, errors.New("--action must be click, fill, or submit")
	}
	if err := browser.ValidateActionRequest(action); err != nil {
		return browser.ActionRequest{}, err
	}
	return action, nil
}

func printBrowserAction(cmd *cobra.Command, outcome browser.ActionOutcome, jsonOutput bool) error {
	text := fmt.Sprintf("URL: %s\nNavigated: %t\nRequests: %d\n",
		outcome.URL, outcome.Navigated, len(outcome.Requests))
	if outcome.Truncated {
		text += "Truncated: true\n"
	}
	return printBrowserResult(cmd, outcome, "browser action", text, jsonOutput)
}

func newBrowserSessionInspectCommand() *cobra.Command {
	var connection browserConnectionFlags
	var jsonOutput bool
	command := &cobra.Command{
		Use:   "inspect <session-id>",
		Short: "Collect a secret-free DOM snapshot from an authorized session",
		Long: "The snapshot contains only structural metadata: element counts, forms, field names/types/state, " +
			"and interactive controls. It never contains page text, control values, cookies, storage, headers, " +
			"or credentials; URLs are sanitized and every list is capped.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withProgramStore(cmd, func(database *store.Store) error {
				authorization, err := database.AuthorizeBrowserInspection(cmd.Context(), args[0], time.Now().UTC())
				if err != nil {
					return err
				}
				client, err := connection.client()
				if err != nil {
					return err
				}
				snapshot, err := client.Inspect(cmd.Context(), authorization.Session.ID)
				if err != nil {
					if errors.Is(err, browser.ErrEgressBlocked) {
						return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
					}
					return err
				}
				if err := authorization.VerifyBrowserActionOutcome(snapshot.URL); err != nil {
					return closeEscapedBrowserSession(cmd, database, client, authorization.Session.ID, err)
				}
				return printBrowserInspection(cmd, snapshot, jsonOutput)
			})
		},
	}
	connection.bind(command)
	command.Flags().BoolVar(&jsonOutput, "json", false, "Emit the DOM snapshot as JSON")
	return command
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

func printBrowserNavigation(cmd *cobra.Command, navigation browser.Navigation, jsonOutput bool) error {
	text := fmt.Sprintf("URL: %s\nStatus: %d\nRequests: %d\n",
		navigation.URL, navigation.Status, len(navigation.Requests))
	if navigation.Truncated {
		text += "Truncated: true\n"
	}
	return printBrowserResult(cmd, navigation, "browser navigation", text, jsonOutput)
}

// printBrowserResult renders one worker outcome, as JSON or as preformatted
// text, so navigation and action output cannot drift apart.
func printBrowserResult[T any](cmd *cobra.Command, value T, label, text string, jsonOutput bool) error {
	if !jsonOutput {
		_, err := fmt.Fprint(cmd.OutOrStdout(), text)
		return err
	}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", label, err)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
	return err
}

// closeEscapedBrowserSession fails closed when a navigation leaves the
// authorized scope: the worker context and the durable session are both closed
// so cookies and page state from the escaped origin cannot be reused.
func closeEscapedBrowserSession(cmd *cobra.Command, database *store.Store, client *browser.Client, sessionID string, cause error) error {
	closeErr := client.CloseSession(cmd.Context(), sessionID)
	if errors.Is(closeErr, browser.ErrSessionNotFound) {
		closeErr = nil
	}
	var recordErr error
	if _, err := database.CloseBrowserSession(cmd.Context(), sessionID, time.Now().UTC()); err != nil {
		recordErr = err
	}
	if closeErr != nil || recordErr != nil {
		return fmt.Errorf("browser session left the authorized scope; closing session %s also failed: %w",
			sessionID, errors.Join(cause, closeErr, recordErr))
	}
	return fmt.Errorf("browser session left the authorized scope; session %s was closed: %w", sessionID, cause)
}

func newBrowserSessionCloseCommand() *cobra.Command {
	var connection browserConnectionFlags
	var force bool
	command := &cobra.Command{
		Use:   "close <session-id>",
		Short: "Close a recorded browser session and its browser context",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withProgramStore(cmd, func(database *store.Store) error {
				if _, err := database.GetBrowserSession(cmd.Context(), args[0]); err != nil {
					return err
				}
				if !force {
					client, err := connection.client()
					if err != nil {
						return err
					}
					if err := client.CloseSession(cmd.Context(), args[0]); err != nil &&
						!errors.Is(err, browser.ErrSessionNotFound) {
						return err
					}
				}
				closed, err := database.CloseBrowserSession(cmd.Context(), args[0], time.Now().UTC())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Closed browser session %s\n", closed.ID)
				return err
			})
		},
	}
	connection.bind(command)
	command.Flags().BoolVar(&force, "force", false, "Mark the session closed without contacting the worker (use after a worker crash)")
	return command
}

func printBrowserSession(cmd *cobra.Command, view browserSessionView, jsonOutput bool) error {
	if jsonOutput {
		encoded, err := json.MarshalIndent(view, "", "  ")
		if err != nil {
			return fmt.Errorf("encode browser session: %w", err)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Session: %s\nProgram: %s\nTest account: %s\nScope hash: %s\nPolicy revision: %d\nStatus: %s\n",
		view.SessionID, view.ProgramID, view.TestAccountID, view.ScopeHash, view.PolicyRevision, view.Status)
	return err
}
