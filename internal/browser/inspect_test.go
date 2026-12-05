package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func validInspection() DOMSnapshot {
	return DOMSnapshot{
		URL:      "https://app.example.test/dashboard",
		Elements: 12,
		Counts: DOMCounts{
			Forms: 1, Inputs: 2, Buttons: 1, Links: 1,
			Selects: 0, Textareas: 0, Scripts: 3, Iframes: 0,
		},
		Forms: []DOMForm{{
			Action: "https://app.example.test/login",
			Method: "post",
			Fields: []DOMField{
				{Name: "username", Type: "text", Required: true, Autocomplete: "username"},
				{Name: "password", Type: "password", Autocomplete: "current-password"},
			},
		}},
		Controls: []DOMControl{
			{Tag: "a", URL: "https://app.example.test/help"},
			{Tag: "button", Type: "submit", Name: "login"},
		},
	}
}

func TestClientInspect(t *testing.T) {
	client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
		requireAuthorization(t, request)
		if request.Method != http.MethodGet || request.URL.Path != "/v1/sessions/"+testSessionID+"/dom" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			response.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(t, response, validInspection())
	})
	snapshot, err := client.Inspect(context.Background(), testSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.URL != "https://app.example.test/dashboard" || snapshot.Elements != 12 ||
		snapshot.Counts.Forms != 1 || snapshot.Counts.Inputs != 2 ||
		len(snapshot.Forms) != 1 || snapshot.Forms[0].Method != "post" ||
		len(snapshot.Forms[0].Fields) != 2 || len(snapshot.Controls) != 2 ||
		snapshot.Controls[0].URL != "https://app.example.test/help" ||
		snapshot.Truncated {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

func TestClientRejectsInvalidInspectionResponses(t *testing.T) {
	cases := []string{
		`{"url":"about:blank","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/?token=1","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/#fragment","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://user:pass@example.test/","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/","elements":-1,"counts":{},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{"forms":-1},"forms":[],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[{"action":"","method":"delete","fields":[]}],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[{"action":"","method":"get","fields":[{"name":"a\nb","type":"text","required":false,"disabled":false,"autocomplete":""}]}],"controls":[],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[],"controls":[{"tag":"script","type":"","name":"","url":""}],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[],"controls":[{"tag":"input","type":"text","name":"x","url":"https://example.test/"}],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[],"controls":[{"tag":"a","type":"","name":"","url":"https://example.test/?q=1"}],"truncated":false}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false} {}`,
		`{"url":"https://example.test/","elements":0,"counts":{},"forms":[],"controls":[],"truncated":false,"extra":true}`,
	}
	tooManyForms := validInspection()
	tooManyForms.Forms = make([]DOMForm, MaxDOMForms+1)
	for index := range tooManyForms.Forms {
		tooManyForms.Forms[index] = DOMForm{Action: "", Method: "get", Fields: []DOMField{}}
	}
	encodedForms, err := json.Marshal(tooManyForms)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedForms))

	tooManyFields := validInspection()
	tooManyFields.Forms = []DOMForm{{Action: "", Method: "get", Fields: make([]DOMField, MaxDOMFields+1)}}
	for index := range tooManyFields.Forms[0].Fields {
		tooManyFields.Forms[0].Fields[index] = DOMField{Name: "field", Type: "text"}
	}
	encodedFields, err := json.Marshal(tooManyFields)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedFields))

	tooManyControls := validInspection()
	tooManyControls.Controls = make([]DOMControl, MaxDOMControls+1)
	for index := range tooManyControls.Controls {
		tooManyControls.Controls[index] = DOMControl{Tag: "button", Type: "submit"}
	}
	encodedControls, err := json.Marshal(tooManyControls)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedControls))

	for _, body := range cases {
		client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
			requireAuthorization(t, request)
			response.WriteHeader(http.StatusOK)
			_, _ = response.Write([]byte(body))
		})
		if _, err := client.Inspect(context.Background(), testSessionID); !errors.Is(err, ErrProtocol) {
			t.Fatalf("inspection response %s error = %v, want ErrProtocol", body, err)
		}
	}
}

func TestClientRejectsInvalidSessionIDBeforeInspection(t *testing.T) {
	client := newTestClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("inspection with an invalid session id reached the worker")
	})
	for _, sessionID := range []string{"", "abc", "11111111111141118111111111111111"} {
		if _, err := client.Inspect(context.Background(), sessionID); err == nil {
			t.Fatalf("invalid session id %q was accepted", sessionID)
		}
	}
}

func TestClientMapsInspectionFailure(t *testing.T) {
	client := newTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusUnprocessableEntity)
		writeJSON(t, response, map[string]any{
			"error": map[string]string{"code": "inspection_failed"},
		})
	})
	if _, err := client.Inspect(context.Background(), testSessionID); !errors.Is(err, ErrInspectionFailed) {
		t.Fatalf("inspection failure error = %v, want ErrInspectionFailed", err)
	}

	actionClient := newTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusUnprocessableEntity)
		writeJSON(t, response, map[string]any{
			"error": map[string]string{"code": "action_failed"},
		})
	})
	if _, err := actionClient.Act(context.Background(), testSessionID,
		ActionRequest{Action: ActionClick, Selector: "#login"}); !errors.Is(err, ErrActionFailed) {
		t.Fatalf("action failure error = %v, want ErrActionFailed", err)
	}
}

func TestInspectionRejectsSanitizedURLViolations(t *testing.T) {
	cases := []string{
		"https://example.test/?q=1",
		"https://example.test/?",
		"https://example.test/#fragment",
		"https://user:pass@example.test/",
		"javascript:alert(1)",
	}
	for _, raw := range cases {
		if err := validateInspectedURL(raw); err == nil {
			t.Fatalf("unsanitized URL %q was accepted", raw)
		}
	}
	if err := validateInspectedURL(""); err != nil {
		t.Fatalf("empty action URL was rejected: %v", err)
	}
	if err := validateInspectedURL("https://example.test/path"); err != nil {
		t.Fatalf("sanitized URL was rejected: %v", err)
	}
}

func TestInspectionStringLimits(t *testing.T) {
	if err := validateDOMString(strings.Repeat("a", MaxDOMNameBytes), MaxDOMNameBytes); err != nil {
		t.Fatalf("exact-length name was rejected: %v", err)
	}
	if err := validateDOMString(strings.Repeat("a", MaxDOMNameBytes+1), MaxDOMNameBytes); err == nil {
		t.Fatal("oversized name was accepted")
	}
	if err := validateDOMString(" name", MaxDOMNameBytes); err == nil {
		t.Fatal("name with leading space was accepted")
	}
	if err := validateDOMString("naïve", MaxDOMNameBytes); err == nil {
		t.Fatal("non-ASCII name was accepted")
	}
}
