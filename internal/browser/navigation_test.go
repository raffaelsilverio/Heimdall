package browser

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestClientNavigate(t *testing.T) {
	const target = "https://app.example.test/login?next=%2Fdashboard"
	const finalURL = "https://app.example.test/dashboard"
	var requestBody map[string]any
	client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
		requireAuthorization(t, request)
		if request.Method != http.MethodPost || request.URL.Path != "/v1/sessions/"+testSessionID+"/navigate" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			response.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
			t.Errorf("decode navigation body: %v", err)
		}
		writeJSON(t, response, Navigation{URL: finalURL, Status: http.StatusOK})
	})
	navigation, err := client.Navigate(context.Background(), testSessionID, target)
	if err != nil {
		t.Fatal(err)
	}
	if navigation.URL != finalURL || navigation.Status != http.StatusOK {
		t.Fatalf("navigation = %+v", navigation)
	}
	if len(requestBody) != 1 || requestBody["url"] != target {
		t.Fatalf("navigation request body = %v, want only the target url", requestBody)
	}
}

func TestClientRejectsUnsafeNavigationBeforeNetwork(t *testing.T) {
	client := newTestClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("unsafe navigation reached the worker")
	})
	targets := []string{
		"",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"data:text/html,hi",
		"//example.test/",
		"https://user:pass@example.test/",
		"https://example.test:99999/",
		"https://example.test/ has space",
		"https://example.test\\@evil.test/",
		"https://example.test/" + strings.Repeat("a", MaxURLBytes),
	}
	for _, target := range targets {
		if _, err := client.Navigate(context.Background(), testSessionID, target); err == nil {
			t.Fatalf("unsafe navigation target %q was sent", target)
		}
	}
	for _, sessionID := range []string{"", "abc", "11111111111141118111111111111111"} {
		if _, err := client.Navigate(context.Background(), sessionID, "https://example.test/"); err == nil {
			t.Fatalf("invalid session id %q was sent", sessionID)
		}
	}
}

func TestClientRejectsInvalidNavigationResponses(t *testing.T) {
	cases := []string{
		`{"url":"about:blank","status":200}`,
		`{"url":"https://example.test/","status":700}`,
		`{"url":"https://example.test/","status":-1}`,
		`{"url":"https://example.test/","status":200,"extra":true}`,
		`{"url":"https://example.test/","status":200} {}`,
	}
	for _, body := range cases {
		client := newTestClient(t, func(response http.ResponseWriter, request *http.Request) {
			requireAuthorization(t, request)
			response.WriteHeader(http.StatusOK)
			_, _ = response.Write([]byte(body))
		})
		if _, err := client.Navigate(context.Background(), testSessionID, "https://example.test/"); !errors.Is(err, ErrProtocol) {
			t.Fatalf("navigation response %s error = %v, want ErrProtocol", body, err)
		}
	}
}
