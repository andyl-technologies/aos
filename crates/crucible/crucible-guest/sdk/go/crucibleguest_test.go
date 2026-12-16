package crucibleguest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testFastID = "0101010101010101010101010101010101010101010101010101010101010101"
	testSafeID = "0202020202020202020202020202020202020202020202020202020202020202"
)

// TestHelperProcess emulates the crucible-guest binary for subprocess exec tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_CRUCIBLE_MOCK") != "1" {
		return
	}
	args := os.Args
	sep := -1
	for i, arg := range args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		os.Exit(2)
	}
	guestArgs := args[sep+1:]
	if logPath := os.Getenv("CRUCIBLE_MOCK_LOG"); logPath != "" {
		encoded, err := json.Marshal(guestArgs)
		if err != nil {
			os.Exit(2)
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(2)
		}
		_, _ = f.Write(append(encoded, '\n'))
		_ = f.Close()
	}

	switch os.Getenv("CRUCIBLE_MOCK_MODE") {
	case "fail":
		_, _ = fmt.Fprintln(os.Stderr, "doorbell unavailable")
		os.Exit(1)
	case "bad-reply":
		fmt.Println("u64=999")
		os.Exit(0)
	}

	if len(guestArgs) >= 2 && guestArgs[0] == "selectable" {
		switch guestArgs[1] {
		case "choose-bool":
			fmt.Println("boolean=true")
		case "choose-u64":
			fmt.Println("u64=7")
		case "choose-discrete":
			fmt.Println("discrete=" + testFastID)
		case "choose-group":
			fmt.Println("recovery.fast=boolean:false")
			fmt.Println("recovery.retries=u64:5")
			fmt.Println("recovery.strategy=discrete:" + testFastID)
		}
	} else if len(guestArgs) >= 2 && guestArgs[0] == "get-random" {
		width, err := strconv.Atoi(guestArgs[1])
		if err != nil {
			os.Exit(2)
		}
		sample := []byte{0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab, 0x90}
		fmt.Println(hex.EncodeToString(sample[:width]))
	}
	os.Exit(0)
}

func newSubprocessMockClient(t *testing.T, mode string, fallback bool) (*Client, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "invocations.jsonl")
	tr := &ExecTransport{
		Binary:    exe,
		ExtraArgs: []string{"-test.run=TestHelperProcess", "--"},
		Env: []string{
			"GO_WANT_CRUCIBLE_MOCK=1",
			"CRUCIBLE_MOCK_MODE=" + mode,
			"CRUCIBLE_MOCK_LOG=" + logPath,
		},
		UseEnv: true,
	}
	c := NewClient(
		WithTransport(tr),
		WithFallback(fallback),
		WithTimeout(5*time.Second),
		WithEnv(map[string]string{}),
	)
	return c, logPath
}

func readInvocations(t *testing.T, logPath string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read mock log: %v", err)
	}
	var lines [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var argv []string
		if err := json.Unmarshal([]byte(line), &argv); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		lines = append(lines, argv)
	}
	return lines
}

func TestLiveMockTypedHandlesAndOptions(t *testing.T) {
	ctx := context.Background()
	client, logPath := newSubprocessMockClient(t, "ok", true)

	fastSel, err := client.RegisterBool(ctx, "feature.fast_path", false, WithRequired(true))
	if err != nil || !fastSel.Required() {
		t.Fatalf("RegisterBool = (%v, %v)", fastSel, err)
	}
	retrySel, err := client.RegisterU64(ctx, "retry.limit", 1, 9, 3, WithStep(2), WithUnit("quanta"))
	if err != nil || retrySel.Step() != 2 || retrySel.Unit() != "quanta" {
		t.Fatalf("RegisterU64 = (%v, %v)", retrySel, err)
	}
	policySel, err := client.RegisterDiscrete(ctx, "recovery.policy", testSafeID, map[string]string{
		testFastID: "fast",
		testSafeID: "safe",
	})
	if err != nil {
		t.Fatalf("RegisterDiscrete: %v", err)
	}
	bundleSel, err := client.RegisterGroup(ctx, "recovery.bundle", "router-a", "envoy.recovery", []GroupMember{
		BoolMember("recovery.fast", true),
		U64Member("recovery.retries", 1, 9, 3, WithStep(2), WithUnit("count")),
		DiscreteMember("recovery.strategy", testSafeID, map[string]string{
			testFastID: "fast",
			testSafeID: "safe",
		}),
	}, WithGroupVersion(1))
	if err != nil {
		t.Fatalf("RegisterGroup: %v", err)
	}
	if err := client.SetupComplete(ctx); err != nil {
		t.Fatalf("SetupComplete: %v", err)
	}
	if got := client.NextRegisterSequence(); got != 5 {
		t.Fatalf("NextRegisterSequence = %d, want 5", got)
	}

	bVal, err := fastSel.Choose(ctx, "req/1")
	if err != nil || !bVal {
		t.Fatalf("fastSel.Choose = (%v, %v), want (true, nil)", bVal, err)
	}
	uVal, err := retrySel.Choose(ctx, "req/1")
	if err != nil || uVal != 7 {
		t.Fatalf("retrySel.Choose = (%d, %v), want (7, nil)", uVal, err)
	}
	dVal, err := policySel.Choose(ctx, "req/1")
	if err != nil || dVal != testFastID {
		t.Fatalf("policySel.Choose = (%q, %v), want (%q, nil)", dVal, err, testFastID)
	}
	if lbl, ok := policySel.LabelFor(dVal); !ok || lbl != "fast" {
		t.Fatalf("LabelFor = (%q, %v), want (fast, true)", lbl, ok)
	}
	gVal, err := bundleSel.Choose(ctx, "req/1")
	if err != nil {
		t.Fatalf("bundleSel.Choose: %v", err)
	}
	if v, ok := gVal["recovery.fast"].Bool(); !ok || v {
		t.Fatalf("group fast = (%v, %v), want (false, true)", v, ok)
	}
	if v, ok := gVal["recovery.retries"].U64(); !ok || v != 5 {
		t.Fatalf("group retries = (%d, %v), want (5, true)", v, ok)
	}
	if v, ok := gVal["recovery.strategy"].Discrete(); !ok || v != testFastID {
		t.Fatalf("group strategy = (%q, %v), want (%q, true)", v, ok, testFastID)
	}
	if got := client.NextRequestSequence(); got != 5 {
		t.Fatalf("NextRequestSequence = %d, want 5", got)
	}

	raw, err := client.RandomBytes(ctx, 4, "backoff")
	if err != nil || !bytes.Equal(raw, []byte{0x78, 0x56, 0x34, 0x12}) {
		t.Fatalf("RandomBytes = (%x, %v)", raw, err)
	}
	r64, err := client.RandomU64(ctx, "backoff")
	if err != nil || r64 != 0x90abcdef12345678 {
		t.Fatalf("RandomU64 = (%x, %v)", r64, err)
	}

	if err := client.Event(ctx, "selection.applied", map[string]string{"policy": "fast", "retry": "7"}); err != nil {
		t.Fatalf("Event: %v", err)
	}
	if err := client.Coverage(ctx, "fast-path"); err != nil {
		t.Fatalf("Coverage: %v", err)
	}
	if err := client.AssertAlways(ctx, "inv.retries", "retries bounded", true); err != nil {
		t.Fatalf("AssertAlways: %v", err)
	}
	if err := client.AssertSometimes(ctx, "cov.fast", "fast path exercised", false); err != nil {
		t.Fatalf("AssertSometimes: %v", err)
	}
	if err := client.Reachable(ctx, "boot.ready", "guest ready"); err != nil {
		t.Fatalf("Reachable: %v", err)
	}
	if err := client.Unreachable(ctx, "bug.dead", "unreachable branch"); err != nil {
		t.Fatalf("Unreachable: %v", err)
	}
	if err := client.TestDone(ctx); err != nil {
		t.Fatalf("TestDone: %v", err)
	}

	invocations := readInvocations(t, logPath)
	wantFirst := []string{"selectable", "register-bool", "1", "feature.fast_path", "false"}
	if !reflect.DeepEqual(invocations[0], wantFirst) {
		t.Fatalf("first invocation = %v, want %v", invocations[0], wantFirst)
	}
	wantEvent := []string{"event", "selection.applied", "policy=fast", "retry=7"}
	if !reflect.DeepEqual(invocations[11], wantEvent) {
		t.Fatalf("event invocation = %v, want %v", invocations[11], wantEvent)
	}
}

func TestFallbackOutsideCrucible(t *testing.T) {
	ctx := context.Background()
	client, logPath := newSubprocessMockClient(t, "fail", true)

	flagSel, err := client.RegisterBool(ctx, "feature.enabled", true)
	if err != nil {
		t.Fatalf("RegisterBool fallback: %v", err)
	}
	if !client.FallbackActive() {
		t.Fatalf("expected FallbackActive() == true after failing invocation")
	}
	retrySel, err := client.RegisterU64(ctx, "retry.limit", 1, 9, 5, WithStep(2))
	if err != nil {
		t.Fatalf("RegisterU64 fallback: %v", err)
	}
	policySel, err := client.RegisterDiscrete(ctx, "policy", testSafeID, map[string]string{
		testFastID: "fast",
		testSafeID: "safe",
	})
	if err != nil {
		t.Fatalf("RegisterDiscrete fallback: %v", err)
	}
	bundleSel, err := client.RegisterGroup(ctx, "bundle", "node-a", "app", []GroupMember{
		BoolMember("flag", false),
		U64Member("count", 0, 10, 4),
	})
	if err != nil {
		t.Fatalf("RegisterGroup fallback: %v", err)
	}
	if err := client.SetupComplete(ctx); err != nil {
		t.Fatalf("SetupComplete fallback: %v", err)
	}
	if v, err := flagSel.Choose(ctx, "req/1"); err != nil || !v {
		t.Fatalf("flagSel.Choose = (%v, %v), want (true, nil)", v, err)
	}
	if v, err := retrySel.Choose(ctx, "req/1"); err != nil || v != 5 {
		t.Fatalf("retrySel.Choose = (%d, %v), want (5, nil)", v, err)
	}
	if v, err := policySel.Choose(ctx, "req/1"); err != nil || v != testSafeID {
		t.Fatalf("policySel.Choose = (%q, %v), want (%q, nil)", v, err, testSafeID)
	}
	gVal, err := bundleSel.Choose(ctx, "req/1")
	if err != nil {
		t.Fatalf("bundleSel.Choose fallback: %v", err)
	}
	if v, ok := gVal["count"].U64(); !ok || v != 4 {
		t.Fatalf("bundleSel count = (%d, %v), want (4, true)", v, ok)
	}
	randBytes, err := client.RandomBytes(ctx, 4, "fallback")
	if err != nil || len(randBytes) != 4 {
		t.Fatalf("RandomBytes fallback = (%x, %v)", randBytes, err)
	}
	if _, err := client.RandomU64(ctx, "fallback"); err != nil {
		t.Fatalf("RandomU64 fallback: %v", err)
	}
	if err := client.TestDone(ctx); err != nil {
		t.Fatalf("TestDone fallback: %v", err)
	}
	if got := len(readInvocations(t, logPath)); got != 1 {
		t.Fatalf("expected 1 invocation before latching fallback, got %d", got)
	}
}

func TestErrorsIsAsStrictAndValidation(t *testing.T) {
	ctx := context.Background()

	strict := NewClient(WithBinary("/nonexistent/crucible-guest"), WithStrict(), WithEnv(map[string]string{}))
	err := strict.SetupComplete(ctx)
	if !errors.Is(err, ErrTransport) {
		t.Fatalf("expected ErrTransport, got %v", err)
	}
	var ce *Error
	if !errors.As(err, &ce) || ce.Op != "setup-complete" {
		t.Fatalf("expected *Error with Op=setup-complete, got %#v", ce)
	}

	badClient, _ := newSubprocessMockClient(t, "bad-reply", true)
	retrySel, err := badClient.RegisterU64(ctx, "retry.limit", 1, 9, 3, WithStep(2))
	if err != nil {
		t.Fatalf("RegisterU64: %v", err)
	}
	if _, err := retrySel.Choose(ctx, "req/1"); !errors.Is(err, ErrInvalidReply) {
		t.Fatalf("expected ErrInvalidReply, got %v", err)
	}

	disabled := NewClient(WithEnv(map[string]string{"CRUCIBLE_GUEST_DISABLE": "1"}))
	if !disabled.FallbackActive() {
		t.Fatalf("expected CRUCIBLE_GUEST_DISABLE=1 to activate fallback")
	}
	if _, err := disabled.RegisterU64(ctx, "bad.step", 1, 9, 4, WithStep(2)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for off-step default, got %v", err)
	}
	if _, err := disabled.ChooseBool(ctx, "missing", "req/1"); !errors.Is(err, ErrUnknownSelectable) {
		t.Fatalf("expected ErrUnknownSelectable, got %v", err)
	}
	if _, err := disabled.RegisterBool(ctx, "dup.id", true); err != nil {
		t.Fatalf("RegisterBool: %v", err)
	}
	if _, err := disabled.RegisterBool(ctx, "dup.id", false); !errors.Is(err, ErrDuplicateSelectable) {
		t.Fatalf("expected ErrDuplicateSelectable, got %v", err)
	}
	if _, err := disabled.ChooseU64(ctx, "dup.id", "req/1"); !errors.Is(err, ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}
	if _, err := disabled.RandomBytes(ctx, 0, "tag"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for width=0, got %v", err)
	}
}
