package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func validJavaScriptInspection() JavaScriptSnapshot {
	return JavaScriptSnapshot{
		URL: "https://app.example.test/dashboard",
		Issues: []JSIssue{
			{
				Kind: "pageerror", Name: "TypeError",
				Source: "https://app.example.test/app.js",
				Line:   9, Column: 3,
				MessageSHA256: strings.Repeat("a", 64),
				StackSHA256:   strings.Repeat("b", 64),
			},
			{
				Kind: "console", Name: "",
				Source: "https://app.example.test/app.js",
				Line:   5, Column: 1,
				MessageSHA256: strings.Repeat("c", 64),
			},
		},
		IssueCount: 2,
		Storage: JSStorage{
			LocalKeys:   []string{"theme", "session_id"},
			SessionKeys: []string{"csrf"},
		},
		Scripts: []JSScript{
			{Src: "https://app.example.test/app.js", Type: "module"},
		},
		InlineHandlerElements: 2,
	}
}

func TestClientInspectJavaScript(t *testing.T) {
	client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
		requireAuthorization(t, request)
		if request.Method != http.MethodGet || request.URL.Path != "/v1/sessions/"+testSessionID+"/js" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			response.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(t, response, validJavaScriptInspection())
	})
	snapshot, err := client.InspectJavaScript(context.Background(), testSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.URL != "https://app.example.test/dashboard" || snapshot.IssueCount != 2 ||
		len(snapshot.Issues) != 2 || snapshot.Issues[0].Kind != "pageerror" ||
		snapshot.Issues[0].Name != "TypeError" ||
		snapshot.Storage.LocalKeys[1] != "session_id" ||
		len(snapshot.Scripts) != 1 || snapshot.Scripts[0].Type != "module" ||
		snapshot.InlineHandlerElements != 2 || snapshot.Truncated {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

func TestClientRejectsInvalidJavaScriptInspectionResponses(t *testing.T) {
	cases := []string{
		`{"url":"about:blank","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/?q=1","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":-1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"log","name":"","source":"","line":0,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"pageerror","name":"","source":"","line":0,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"console","name":"TypeError","source":"","line":0,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"pageerror","name":"TypeError","source":"https://example.test/app.js?q=1","line":0,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"pageerror","name":"TypeError","source":"","line":-1,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"pageerror","name":"TypeError","source":"","line":0,"column":0,"message_sha256":"A","stack_sha256":""}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[{"kind":"console","name":"","source":"","line":0,"column":0,"message_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","stack_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"issue_count":1,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":[""],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":["a","a"],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":["bad\nkey"],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[{"src":"https://example.test/app.js?q=1","type":"module","inline":false}],"inline_handler_elements":0,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":5001,"truncated":false}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false} {}`,
		`{"url":"https://example.test/","issues":[],"issue_count":0,"storage":{"local_keys":[],"session_keys":[],"truncated":false},"scripts":[],"inline_handler_elements":0,"truncated":false,"extra":true}`,
	}
	issueCountMismatch := validJavaScriptInspection()
	issueCountMismatch.IssueCount = 1
	encodedMismatch, err := json.Marshal(issueCountMismatch)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedMismatch))

	tooManyIssues := validJavaScriptInspection()
	tooManyIssues.Issues = make([]JSIssue, MaxJSIssues+1)
	for index := range tooManyIssues.Issues {
		tooManyIssues.Issues[index] = JSIssue{
			Kind: "pageerror", Name: "Error",
			MessageSHA256: strings.Repeat("a", 64),
		}
	}
	tooManyIssues.IssueCount = len(tooManyIssues.Issues)
	encodedIssues, err := json.Marshal(tooManyIssues)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedIssues))

	tooManyKeys := validJavaScriptInspection()
	tooManyKeys.Storage.LocalKeys = make([]string, MaxJSStorageKeys+1)
	for index := range tooManyKeys.Storage.LocalKeys {
		tooManyKeys.Storage.LocalKeys[index] = "key"
	}
	encodedKeys, err := json.Marshal(tooManyKeys)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedKeys))

	tooManyScripts := validJavaScriptInspection()
	tooManyScripts.Scripts = make([]JSScript, MaxJSScripts+1)
	for index := range tooManyScripts.Scripts {
		tooManyScripts.Scripts[index] = JSScript{Type: "text/javascript"}
	}
	encodedScripts, err := json.Marshal(tooManyScripts)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, string(encodedScripts))

	for _, body := range cases {
		client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
			requireAuthorization(t, request)
			response.WriteHeader(http.StatusOK)
			_, _ = response.Write([]byte(body))
		})
		if _, err := client.InspectJavaScript(context.Background(), testSessionID); !errors.Is(err, ErrProtocol) {
			t.Fatalf("JavaScript inspection response %s error = %v, want ErrProtocol", body, err)
		}
	}
}

func TestClientRejectsInvalidSessionIDBeforeJavaScriptInspection(t *testing.T) {
	client := newTestClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("JavaScript inspection with an invalid session id reached the worker")
	})
	for _, sessionID := range []string{"", "abc", "11111111111141118111111111111111"} {
		if _, err := client.InspectJavaScript(context.Background(), sessionID); err == nil {
			t.Fatalf("invalid session id %q was accepted", sessionID)
		}
	}
}

func TestClientMapsJavaScriptInspectionFailure(t *testing.T) {
	client := newTestClient(t, func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusUnprocessableEntity)
		writeJSON(t, response, map[string]any{
			"error": map[string]string{"code": "inspection_failed"},
		})
	})
	if _, err := client.InspectJavaScript(context.Background(), testSessionID); !errors.Is(err, ErrInspectionFailed) {
		t.Fatalf("JavaScript inspection failure error = %v, want ErrInspectionFailed", err)
	}
}
