package inline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nonFeature/heatbot/internal/store"
)

const bridgeFlowID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// sessionOAuthBridge models flow-scoped ack and provider-scoped cancel.
type sessionOAuthBridge struct {
	mu           sync.Mutex
	current      OAuthResult
	ackErr       error
	cancelErr    error
	beforeResult func()
	beforeAck    func()
	beforeStart  func()
	resultCalls  int
	ackCalls     int
	startCalls   int
	cancels      []string
}

func (f *sessionOAuthBridge) Start(_ context.Context, _, provider string) (string, error) {
	f.mu.Lock()
	f.startCalls++
	hook := f.beforeStart
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if provider == "github" {
		return "https://github.com/login/oauth/authorize?state=new", nil
	}
	return "https://wakatime.com/oauth/authorize?state=new", nil
}

func (f *sessionOAuthBridge) Result(_ context.Context, _ string) (OAuthResult, error) {
	f.mu.Lock()
	f.resultCalls++
	result, hook := f.current, f.beforeResult
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if result.Status == "" {
		result.Status = "idle"
	}
	return result, nil
}

func (f *sessionOAuthBridge) Acknowledge(_ context.Context, _, flowID string) error {
	f.mu.Lock()
	f.ackCalls++
	hook := f.beforeAck
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ackErr != nil {
		return f.ackErr
	}
	if f.current.FlowID == flowID && (f.current.Status == "complete" || f.current.Status == "error") {
		f.current = OAuthResult{Status: "idle"}
	}
	return nil
}

func (f *sessionOAuthBridge) Cancel(_ context.Context, _, provider string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, provider)
	if f.cancelErr != nil {
		return f.cancelErr
	}
	if f.current.Provider == provider {
		f.current = OAuthResult{Status: "idle"}
	}
	return nil
}

func receiveOAuthAnswer(t *testing.T, done <-chan string) string {
	t.Helper()
	select {
	case answer := <-done:
		return answer
	case <-time.After(3 * time.Second):
		t.Fatal("OAuth operation did not finish")
		return ""
	}
}

func waitOAuthHook(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("OAuth operation did not reach bridge hook")
	}
}

func TestConcurrentSelfLookupsCannotPollBeforeAcknowledgement(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	bridge := &sessionOAuthBridge{
		current: OAuthResult{Status: "complete", Provider: "github", Identity: "octocat", FlowID: bridgeFlowID},
	}
	bridge.beforeAck = func() {
		select {
		case entered <- struct{}{}:
		case <-release:
		}
		<-release
	}
	h := newOAuthHandler(t, bridge)
	markTestFlow(t, h, "github")
	first, second := make(chan string, 1), make(chan string, 1)
	go func() { first <- h.LookupAll(context.Background(), 1001, "1001") }()
	waitOAuthHook(t, entered)
	go func() { second <- h.Handle(context.Background(), 1001, "u - second") }()
	// Give an overlapping request a chance to reach the bridge while ack is blocked.
	select {
	case <-entered:
		once.Do(func() { close(release) })
		receiveOAuthAnswer(t, first)
		receiveOAuthAnswer(t, second)
		t.Fatal("concurrent self lookup reapplied the unacknowledged completion")
	case <-time.After(100 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	if got := receiveOAuthAnswer(t, first); got != "info gh=octocat" {
		t.Fatalf("first lookup = %q", got)
	}
	if got := receiveOAuthAnswer(t, second); got != "info gh=octocat" {
		t.Fatalf("second lookup = %q", got)
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if bridge.ackCalls != 1 {
		t.Fatalf("completion applied/acked %d times, want once", bridge.ackCalls)
	}
}

func TestConcurrentUnlinkCannotBeUndoneByCapturedCompletion(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			identity := "octocat"
			if provider == "wakatime" {
				identity = testWakaID
			}
			bridge := &sessionOAuthBridge{
				current: OAuthResult{Status: "complete", Provider: provider, Identity: identity, FlowID: bridgeFlowID},
				beforeResult: func() {
					close(entered)
					<-release
				},
			}
			h := newOAuthHandler(t, bridge)
			markTestFlow(t, h, provider)
			if provider == "github" {
				if err := h.Store.ActivateOAuth(1001, identity); err != nil {
					t.Fatal(err)
				}
			} else if err := h.Store.SetWakatime(1001, identity); err != nil {
				t.Fatal(err)
			}
			polled, unlinked := make(chan string, 1), make(chan string, 1)
			go func() { polled <- h.LookupAll(context.Background(), 1001, "1001") }()
			waitOAuthHook(t, entered)
			go func() {
				if provider == "github" {
					unlinked <- h.Unlink(1001)
				} else {
					unlinked <- h.UnlinkWakatime(1001)
				}
			}()
			early := ""
			select {
			case early = <-unlinked:
			case <-time.After(100 * time.Millisecond):
			}
			once.Do(func() { close(release) })
			receiveOAuthAnswer(t, polled)
			if early == "" {
				early = receiveOAuthAnswer(t, unlinked)
			}
			if early != "deleted" {
				t.Fatalf("unlink = %q", early)
			}
			user, err := h.Store.Get(1001)
			if !errors.Is(err, store.ErrNotFound) && (err != nil || user.Login != "" || user.WakatimeID != "") {
				t.Fatalf("captured completion restored the unlinked profile: %+v, %v", user, err)
			}
			bridge.mu.Lock()
			defer bridge.mu.Unlock()
			if bridge.ackCalls != 1 || len(bridge.cancels) != 0 || bridge.current.Status != "idle" {
				t.Fatalf("already acknowledged flow: acks=%d cancellations=%v", bridge.ackCalls, bridge.cancels)
			}
		})
	}
}

func TestAckFailureThenUnlinkCannotRestoreCompletion(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			identity, command := "octocat", "d"
			if provider == "wakatime" {
				identity, command = testWakaID, "dw"
			}
			bridge := &sessionOAuthBridge{
				current: OAuthResult{Status: "complete", Provider: provider, Identity: identity, FlowID: bridgeFlowID},
				ackErr:  errors.New("ack unavailable"),
			}
			h := newOAuthHandler(t, bridge)
			markTestFlow(t, h, provider)
			if got := h.Handle(context.Background(), 1001, "u"); !strings.HasPrefix(got, "info ") {
				t.Fatalf("first completion = %q", got)
			}
			if got := h.Handle(context.Background(), 1001, command); got != "deleted" {
				t.Fatalf("unlink = %q", got)
			}
			if len(bridge.cancels) != 1 || bridge.cancels[0] != provider {
				t.Fatal("missing cancellation after failed ack")
			}
			if got := h.Handle(context.Background(), 1001, "u"); got != "none" {
				t.Fatalf("old completion restored link after failed ack and unlink: %q", got)
			}
		})
	}
}

func TestBridgeStartWaitsForOwnerResult(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			entered, release, started := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
			var once sync.Once
			defer once.Do(func() { close(release) })
			bridge := &sessionOAuthBridge{
				current: OAuthResult{Status: "idle"},
				beforeResult: func() {
					close(entered)
					<-release
				},
				beforeStart: func() { started <- struct{}{} },
			}
			h := newOAuthHandler(t, bridge)
			markTestFlow(t, h, provider)
			polled, linked := make(chan string, 1), make(chan string, 1)
			go func() { polled <- h.LookupAll(context.Background(), 1001, "1001") }()
			waitOAuthHook(t, entered)
			go func() {
				if provider == "github" {
					linked <- h.Link(context.Background(), 1001)
				} else {
					linked <- h.LinkWakatimeOAuth(context.Background(), 1001)
				}
			}()
			overlap := false
			select {
			case <-started:
				overlap = true
			case <-time.After(100 * time.Millisecond):
			}
			once.Do(func() { close(release) })
			receiveOAuthAnswer(t, polled)
			if got := receiveOAuthAnswer(t, linked); !strings.HasPrefix(got, "auth ") {
				t.Fatalf("link = %q", got)
			}
			if overlap {
				t.Fatal("direct start overlapped the owner's in-progress result")
			}
		})
	}
}

func TestTerminalErrorClearsDeadStartMemo(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		for _, code := range []string{"expired", "denied", "provider", "invalid_response"} {
			t.Run(fmt.Sprintf("%s/%s", provider, code), func(t *testing.T) {
				bridge := &sessionOAuthBridge{current: OAuthResult{Status: "error", Provider: provider, FlowID: bridgeFlowID, Error: code}}
				h := newOAuthHandler(t, bridge)
				link := h.Link
				if provider == "wakatime" {
					link = h.LinkWakatimeOAuth
				}
				if got := link(context.Background(), 1001); !strings.HasPrefix(got, "auth ") {
					t.Fatalf("start = %q", got)
				}
				if got := h.LookupAll(context.Background(), 1001, "1001"); !strings.HasPrefix(got, "err ") {
					t.Fatalf("terminal error = %q", got)
				}
				if got := link(context.Background(), 1001); !strings.HasPrefix(got, "auth ") {
					t.Fatalf("retry = %q", got)
				}
				if bridge.startCalls != 2 {
					t.Fatalf("retry reused dead authorization URL: %d starts, want 2", bridge.startCalls)
				}
			})
		}
	}
}
