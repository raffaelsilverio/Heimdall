package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestActionRequestStringRedactsTheValue(t *testing.T) {
	action := ActionRequest{Action: ActionFill, Selector: "#password", Value: "s3cret-marker"}
	rendered := action.String()
	if strings.Contains(rendered, "s3cret-marker") || !strings.Contains(rendered, "REDACTED") {
		t.Fatalf("action string = %q", rendered)
	}
}

func TestClientAct(t *testing.T) {
	const finalURL = "https://app.example.test/dashboard"
	cases := []struct {
		name string
		send ActionRequest
		body map[string]any
	}{
		{
			name: "click",
			send: ActionRequest{Action: ActionClick, Selector: "#login"},
			body: map[string]any{"action": "click", "selector": "#login"},
		},
		{
			name: "submit",
			send: ActionRequest{Action: ActionSubmit, Selector: "form#login"},
			body: map[string]any{"action": "submit", "selector": "form#login"},
		},
		{
			name: "fill",
			send: ActionRequest{Action: ActionFill, Selector: "#password", Value: "s3cret-marker"},
			body: map[string]any{"action": "fill", "selector": "#password", "value": "s3cret-marker"},
		},
		{
			name: "fill empty",
			send: ActionRequest{Action: ActionFill, Selector: "#token", Value: ""},
			body: map[string]any{"action": "fill", "selector": "#token", "value": ""},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var requestBody map[string]any
			client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
				requireAuthorization(t, request)
				if request.Method != http.MethodPost ||
					request.URL.Path != "/v1/sessions/"+testSessionID+"/act" {
					t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
					response.WriteHeader(http.StatusNotFound)
					return
				}
				if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
					t.Errorf("decode action body: %v", err)
				}
				writeJSON(t, response, ActionOutcome{
					URL: finalURL, Navigated: true,
					Requests: []NetworkObservation{
						{Method: "GET", URL: finalURL, Status: http.StatusOK},
						{Method: "POST", URL: "https://collector.example.test/hit", Blocked: true},
					},
				})
			})
			outcome, err := client.Act(context.Background(), testSessionID, testCase.send)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.URL != finalURL || !outcome.Navigated || outcome.Truncated ||
				len(outcome.Requests) != 2 || !outcome.Requests[1].Blocked {
				t.Fatalf("outcome = %+v", outcome)
			}
			if len(requestBody) != len(testCase.body) {
				t.Fatalf("action request body = %v, want %v", requestBody, testCase.body)
			}
			for key, want := range testCase.body {
				if requestBody[key] != want {
					t.Fatalf("action request body[%q] = %v, want %v", key, requestBody[key], want)
				}
			}
		})
	}
}

func TestClientRejectsUnsafeActionsBeforeNetwork(t *testing.T) {
	client := newTestClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("unsafe action reached the worker")
	})
	actions := []ActionRequest{
		{Action: "", Selector: "#login"},
		{Action: "press", Selector: "#login"},
		{Action: ActionClick, Selector: ""},
		{Action: ActionClick, Selector: " #login"},
		{Action: ActionClick, Selector: "#login "},
		{Action: ActionClick, Selector: "#login\n"},
		{Action: ActionClick, Selector: "#lógin"},
		{Action: ActionClick, Selector: "#" + strings.Repeat("a", MaxActionSelectorBytes)},
		{Action: ActionClick, Selector: "#login", Value: "x"},
		{Action: ActionSubmit, Selector: "form#login", Value: "x"},
		{Action: ActionFill, Selector: "#login", Value: strings.Repeat("a", MaxActionValueBytes+1)},
		{Action: ActionFill, Selector: "#login", Value: "pass\nword"},
		{Action: ActionFill, Selector: "#login", Value: "café"},
	}
	for _, action := range actions {
		if _, err := client.Act(context.Background(), testSessionID, action); err == nil {
			t.Fatalf("unsafe action %+v was sent", action)
		}
	}
	for _, sessionID := range []string{"", "abc", "11111111111141118111111111111111"} {
		valid := ActionRequest{Action: ActionClick, Selector: "#login"}
		if _, err := client.Act(context.Background(), sessionID, valid); err == nil {
			t.Fatalf("invalid session id %q was sent", sessionID)
		}
	}
}

func TestClientRejectsInvalidActionResponses(t *testing.T) {
	cases := []string{
		`{"url":"about:blank","navigated":true}`,
		`{"url":"javascript:alert(1)","navigated":true}`,
		`{"url":"https://example.test/","navigated":true,"extra":true}`,
		`{"url":"https://example.test/","navigated":true} {}`,
		`{"url":"https://example.test/","navigated":"yes"}`,
		`{"url":"https://example.test/","navigated":true,"requests":[{"method":"get","url":"https://example.test/","status":200,"redirect":false}],"truncated":false}`,
		`{"url":"https://example.test/","navigated":true,"requests":[{"method":"GET","url":"https://example.test/","status":200,"redirect":false,"blocked":true,"extra":true}],"truncated":false}`,
	}
	tooMany := make([]NetworkObservation, MaxNavigationObservations+1)
	for index := range tooMany {
		tooMany[index] = NetworkObservation{Method: "GET", URL: "https://example.test/", Status: 200}
	}
	encodedTooMany, err := json.Marshal(ActionOutcome{
		URL: "https://example.test/", Navigated: true, Requests: tooMany,
	})
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedTooMany))
	for _, body := range cases {
		client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
			requireAuthorization(t, request)
			response.WriteHeader(http.StatusOK)
			_, _ = response.Write([]byte(body))
		})
		action := ActionRequest{Action: ActionClick, Selector: "#login"}
		if _, err := client.Act(context.Background(), testSessionID, action); !errors.Is(err, ErrProtocol) {
			t.Fatalf("action response %s error = %v, want ErrProtocol", body, err)
		}
	}
}

func TestClientMapsActionFailure(t *testing.T) {
	client := newTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusUnprocessableEntity)
		writeJSON(t, response, map[string]any{"error": map[string]string{"code": "action_failed"}})
	})
	action := ActionRequest{Action: ActionClick, Selector: "#missing"}
	if _, err := client.Act(context.Background(), testSessionID, action); !errors.Is(err, ErrActionFailed) {
		t.Fatalf("action failure error = %v, want ErrActionFailed", err)
	}
}
