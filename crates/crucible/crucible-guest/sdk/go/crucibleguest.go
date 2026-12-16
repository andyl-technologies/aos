// Package crucibleguest provides a zero-dependency idiomatic Go SDK for
// Crucible white-box guest workloads.
//
// Client wraps the static crucible-guest binary (or any custom Transport) so Go
// applications running inside deterministic Crucible VMs can register and query
// typed selectables, emit lifecycle and observational markers, and request
// seeded app-controlled randomness without duplicating the binary doorbell
// codec.
//
// When running outside Crucible (for example during local development or
// ordinary CI), a default Client validates every declaration locally and
// automatically falls back to declared defaults, no-op markers, and
// crypto/rand.
package crucibleguest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultRandomStreamTag matches crucible-guest's default get-random stream tag.
const DefaultRandomStreamTag = "crucible-guest"

const identifierMaxBytes = 128

var (
	// ErrInvalidArgument indicates a caller-supplied domain, identifier, or option error.
	ErrInvalidArgument = errors.New("invalid argument")
	// ErrUnknownSelectable indicates a choice request for an unregistered selectable ID.
	ErrUnknownSelectable = errors.New("unknown selectable")
	// ErrDuplicateSelectable indicates a selectable ID was registered more than once.
	ErrDuplicateSelectable = errors.New("duplicate selectable")
	// ErrKindMismatch indicates a typed choice call did not match the registered kind.
	ErrKindMismatch = errors.New("selectable kind mismatch")
	// ErrTransport indicates the guest transport or crucible-guest binary failed.
	ErrTransport = errors.New("transport failed")
	// ErrInvalidReply indicates crucible-guest emitted a malformed or out-of-domain reply.
	ErrInvalidReply = errors.New("invalid reply")
)

// Error is the structured error returned by Client methods.
// Callers may inspect it with errors.Is (against sentinel errors such as
// ErrTransport or ErrInvalidArgument) or errors.As.
type Error struct {
	Op           string
	SelectableID string
	Detail       string
	Err          error
}

// Error formats the structured error message.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("crucible-guest: ")
	if e.Op != "" {
		b.WriteString(e.Op)
	}
	if e.SelectableID != "" {
		b.WriteString(" [")
		b.WriteString(e.SelectableID)
		b.WriteString("]")
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	return b.String()
}

// Unwrap returns the underlying sentinel error for errors.Is / errors.As.
func (e *Error) Unwrap() error {
	return e.Err
}

func wrapErr(op, id string, sentinel error, detail string) error {
	return &Error{Op: op, SelectableID: id, Detail: detail, Err: sentinel}
}

// Transport executes one crucible-guest command argv and returns trimmed stdout.
// Implementations must return an error wrapping ErrTransport (or any error)
// when the host doorbell or executable is unavailable.
type Transport interface {
	Exec(ctx context.Context, args []string) (string, error)
}

var fallbackBinaryCandidates = []string{
	"/bin/crucible-guest",
	"/crucible-guest",
}

// ExecTransport runs the static crucible-guest binary via os/exec.
type ExecTransport struct {
	Binary    string
	ExtraArgs []string
	Env       []string
	UseEnv    bool
}

// Exec invokes the configured crucible-guest binary with ctx and args.
func (t *ExecTransport) Exec(ctx context.Context, args []string) (string, error) {
	if t == nil || t.Binary == "" {
		return "", fmt.Errorf("%w: crucible-guest binary not found", ErrTransport)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fullArgs := make([]string, 0, len(t.ExtraArgs)+len(args))
	fullArgs = append(fullArgs, t.ExtraArgs...)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, t.Binary, fullArgs...)
	if t.UseEnv {
		cmd.Env = t.Env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("%w: %s", ErrTransport, detail)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// ClientOption configures a Client created by NewClient.
type ClientOption func(*clientConfig)

type clientConfig struct {
	binary      string
	transport   Transport
	timeout     time.Duration
	fallback    bool
	env         map[string]string
	envExplicit bool
}

// WithBinary sets an explicit path to the crucible-guest executable.
func WithBinary(path string) ClientOption {
	return func(cfg *clientConfig) {
		cfg.binary = path
	}
}

// WithTransport installs a custom Transport implementation (for example a mock
// transport in tests or a custom IPC bridge).
func WithTransport(t Transport) ClientOption {
	return func(cfg *clientConfig) {
		cfg.transport = t
	}
}

// WithTimeout applies a default per-call timeout whenever the caller's context
// does not already carry an earlier deadline.
func WithTimeout(d time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		cfg.timeout = d
	}
}

// WithFallback enables or disables outside-Crucible automatic fallback.
func WithFallback(enabled bool) ClientOption {
	return func(cfg *clientConfig) {
		cfg.fallback = enabled
	}
}

// WithStrict disables automatic fallback so transport failures fail closed.
func WithStrict() ClientOption {
	return WithFallback(false)
}

// WithEnv supplies an explicit environment map for binary/disable lookups and
// subprocess execution instead of inheriting os.Environ.
func WithEnv(env map[string]string) ClientOption {
	return func(cfg *clientConfig) {
		cfg.env = make(map[string]string, len(env))
		for k, v := range env {
			cfg.env[k] = v
		}
		cfg.envExplicit = true
	}
}

// SelectableOption configures optional metadata on scalar or group selectables.
type SelectableOption func(*selectableOpts)

type selectableOpts struct {
	step     uint64
	stepSet  bool
	unit     string
	required bool
	version  uint32
	verSet   bool
}

// WithStep sets the positive step size on a u64 selectable (default 1).
func WithStep(step uint64) SelectableOption {
	return func(o *selectableOpts) {
		o.step = step
		o.stepSet = true
	}
}

// WithUnit sets the optional physical unit label on a u64 selectable.
func WithUnit(unit string) SelectableOption {
	return func(o *selectableOpts) {
		o.unit = unit
	}
}

// WithRequired records whether the workload considers this selectable required
// in its scenario catalog.
func WithRequired(required bool) SelectableOption {
	return func(o *selectableOpts) {
		o.required = required
	}
}

// WithGroupVersion sets the application version for a registered choice group
// (default 1).
func WithGroupVersion(version uint32) SelectableOption {
	return func(o *selectableOpts) {
		o.version = version
		o.verSet = true
	}
}

// ValueKind identifies the concrete type stored in a GroupValue.
type ValueKind string

const (
	// ValueKindBool represents a boolean group member value.
	ValueKindBool ValueKind = "bool"
	// ValueKindU64 represents an unsigned 64-bit integer group member value.
	ValueKindU64 ValueKind = "u64"
	// ValueKindDiscrete represents a 64-character lowercase hex discrete ID.
	ValueKindDiscrete ValueKind = "discrete"
)

// GroupValue holds one validated member value returned by ChooseGroup.
type GroupValue struct {
	Kind    ValueKind
	boolVal bool
	u64Val  uint64
	discVal string
}

// Bool returns the boolean value if Kind == ValueKindBool.
func (v GroupValue) Bool() (bool, bool) {
	return v.boolVal, v.Kind == ValueKindBool
}

// U64 returns the uint64 value if Kind == ValueKindU64.
func (v GroupValue) U64() (uint64, bool) {
	return v.u64Val, v.Kind == ValueKindU64
}

// Discrete returns the 64-hex alternative ID if Kind == ValueKindDiscrete.
func (v GroupValue) Discrete() (string, bool) {
	return v.discVal, v.Kind == ValueKindDiscrete
}

// GroupMember declares one typed member of an atomic guest choice group.
type GroupMember struct {
	kind         ValueKind
	name         string
	defaultBool  bool
	defaultU64   uint64
	defaultDisc  string
	min          uint64
	max          uint64
	step         uint64
	unit         string
	alternatives []discreteAlt
}

type discreteAlt struct {
	id    string
	label string
}

// BoolMember declares a boolean member of a choice group.
func BoolMember(name string, defaultVal bool) GroupMember {
	return GroupMember{
		kind:        ValueKindBool,
		name:        name,
		defaultBool: defaultVal,
	}
}

// U64Member declares a stepped unsigned 64-bit integer member of a choice group.
func U64Member(name string, min, max, defaultVal uint64, opts ...SelectableOption) GroupMember {
	o := selectableOpts{step: 1}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	step := uint64(1)
	if o.stepSet {
		step = o.step
	}
	return GroupMember{
		kind:       ValueKindU64,
		name:       name,
		min:        min,
		max:        max,
		step:       step,
		defaultU64: defaultVal,
		unit:       o.unit,
	}
}

// DiscreteMember declares a discrete alternative member of a choice group.
func DiscreteMember(name, defaultID string, alternatives map[string]string) GroupMember {
	alts := make([]discreteAlt, 0, len(alternatives))
	for id, label := range alternatives {
		alts = append(alts, discreteAlt{id: id, label: label})
	}
	return GroupMember{
		kind:         ValueKindDiscrete,
		name:         name,
		defaultDisc:  defaultID,
		alternatives: alts,
	}
}

func (m GroupMember) defaultValue() GroupValue {
	switch m.kind {
	case ValueKindBool:
		return GroupValue{Kind: ValueKindBool, boolVal: m.defaultBool}
	case ValueKindU64:
		return GroupValue{Kind: ValueKindU64, u64Val: m.defaultU64}
	default:
		return GroupValue{Kind: ValueKindDiscrete, discVal: m.defaultDisc}
	}
}

func (m GroupMember) validateAndRender() (GroupMember, string, error) {
	if err := validateIdentifier("member name", m.name); err != nil {
		return GroupMember{}, "", err
	}
	switch m.kind {
	case ValueKindBool:
		return m, fmt.Sprintf("bool@%s@%t", m.name, m.defaultBool), nil
	case ValueKindU64:
		if err := validateU64Domain(m.min, m.max, m.step, m.defaultU64); err != nil {
			return GroupMember{}, "", err
		}
		if strings.Contains(m.unit, "@") {
			return GroupMember{}, "", fmt.Errorf("%w: group member unit must not contain '@'", ErrInvalidArgument)
		}
		unitArg := m.unit
		if unitArg == "" {
			unitArg = "-"
		}
		spec := fmt.Sprintf("u64@%s@%d@%d@%d@%d@%s", m.name, m.min, m.max, m.step, m.defaultU64, unitArg)
		return m, spec, nil
	case ValueKindDiscrete:
		altMap := make(map[string]string, len(m.alternatives))
		for _, alt := range m.alternatives {
			altMap[alt.id] = alt.label
		}
		normDefault, normAlts, err := validateDiscreteDomain(m.defaultDisc, altMap, true)
		if err != nil {
			return GroupMember{}, "", err
		}
		parts := make([]string, len(normAlts))
		for i, alt := range normAlts {
			parts[i] = alt.id + "=" + alt.label
		}
		normalized := GroupMember{
			kind:         ValueKindDiscrete,
			name:         m.name,
			defaultDisc:  normDefault,
			alternatives: normAlts,
		}
		spec := fmt.Sprintf("discrete@%s@%s@%s", m.name, normDefault, strings.Join(parts, ","))
		return normalized, spec, nil
	default:
		return GroupMember{}, "", fmt.Errorf("%w: unknown group member kind %q", ErrInvalidArgument, m.kind)
	}
}

// BoolSelectable is a typed handle to a registered boolean selectable.
type BoolSelectable struct {
	id       string
	def      bool
	required bool
	client   *Client
}

// ID returns the registered selectable identifier.
func (s *BoolSelectable) ID() string { return s.id }

// Default returns the declared default value.
func (s *BoolSelectable) Default() bool { return s.def }

// Required reports whether this selectable was marked required.
func (s *BoolSelectable) Required() bool { return s.required }

// Choose queries this boolean selectable at instance.
func (s *BoolSelectable) Choose(ctx context.Context, instance string) (bool, error) {
	return s.client.ChooseBool(ctx, s.id, instance)
}

// U64Selectable is a typed handle to a registered unsigned 64-bit selectable.
type U64Selectable struct {
	id       string
	min      uint64
	max      uint64
	step     uint64
	def      uint64
	unit     string
	required bool
	client   *Client
}

// ID returns the registered selectable identifier.
func (s *U64Selectable) ID() string { return s.id }

// Min returns the inclusive lower bound.
func (s *U64Selectable) Min() uint64 { return s.min }

// Max returns the inclusive upper bound.
func (s *U64Selectable) Max() uint64 { return s.max }

// Step returns the positive step size.
func (s *U64Selectable) Step() uint64 { return s.step }

// Default returns the declared default value.
func (s *U64Selectable) Default() uint64 { return s.def }

// Unit returns the optional unit label (empty if dimensionless).
func (s *U64Selectable) Unit() string { return s.unit }

// Required reports whether this selectable was marked required.
func (s *U64Selectable) Required() bool { return s.required }

// Choose queries this u64 selectable at instance.
func (s *U64Selectable) Choose(ctx context.Context, instance string) (uint64, error) {
	return s.client.ChooseU64(ctx, s.id, instance)
}

// DiscreteSelectable is a typed handle to a registered discrete selectable.
type DiscreteSelectable struct {
	id       string
	def      string
	labels   map[string]string
	required bool
	client   *Client
}

// ID returns the registered selectable identifier.
func (s *DiscreteSelectable) ID() string { return s.id }

// Default returns the declared default 64-hex alternative identifier.
func (s *DiscreteSelectable) Default() string { return s.def }

// Required reports whether this selectable was marked required.
func (s *DiscreteSelectable) Required() bool { return s.required }

// LabelFor returns the human-readable label registered for altID.
func (s *DiscreteSelectable) LabelFor(altID string) (string, bool) {
	lbl, ok := s.labels[strings.ToLower(altID)]
	return lbl, ok
}

// Choose queries this discrete selectable at instance and returns its 64-hex ID.
func (s *DiscreteSelectable) Choose(ctx context.Context, instance string) (string, error) {
	return s.client.ChooseDiscrete(ctx, s.id, instance)
}

// GroupSelectable is a typed handle to a registered atomic choice group.
type GroupSelectable struct {
	id       string
	required bool
	client   *Client
}

// ID returns the registered group selectable identifier.
func (s *GroupSelectable) ID() string { return s.id }

// Required reports whether this group was marked required.
func (s *GroupSelectable) Required() bool { return s.required }

// Choose queries this atomic choice group at instance.
func (s *GroupSelectable) Choose(ctx context.Context, instance string) (map[string]GroupValue, error) {
	return s.client.ChooseGroup(ctx, s.id, instance)
}

type scalarRegistration struct {
	kind         ValueKind
	defaultBool  bool
	defaultU64   uint64
	defaultDisc  string
	min          uint64
	max          uint64
	step         uint64
	alternatives []string
}

type groupRegistration struct {
	node        string
	adapter     string
	version     uint32
	members     []GroupMember
	memberSpecs []string
	defaults    map[string]GroupValue
}

// Client manages monotonic selectable sequence tracking, marker emission,
// randomness requests, and outside-Crucible fallback for a guest process.
// All methods are safe for concurrent use.
type Client struct {
	mu              sync.Mutex
	transport       Transport
	timeout         time.Duration
	fallback        bool
	fallbackActive  bool
	nextRegisterSeq uint64
	nextRequestSeq  uint64
	scalars         map[string]scalarRegistration
	groups          map[string]groupRegistration
}

// NewClient creates a guest Client with automatic outside-Crucible fallback
// enabled by default.
func NewClient(opts ...ClientOption) *Client {
	cfg := clientConfig{
		fallback: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	lookupEnv := os.Getenv
	var envList []string
	if cfg.envExplicit {
		lookupEnv = func(key string) string { return cfg.env[key] }
		envList = make([]string, 0, len(cfg.env))
		for k, v := range cfg.env {
			envList = append(envList, k+"="+v)
		}
		sort.Strings(envList)
	}

	transport := cfg.transport
	var binary string
	if transport == nil {
		binary = resolveBinary(cfg.binary, lookupEnv)
		if binary != "" {
			transport = &ExecTransport{
				Binary: binary,
				Env:    envList,
				UseEnv: cfg.envExplicit,
			}
		}
	}

	disabled := envDisablesCrucible(lookupEnv)
	fallbackActive := cfg.fallback && (disabled || transport == nil)

	return &Client{
		transport:       transport,
		timeout:         cfg.timeout,
		fallback:        cfg.fallback,
		fallbackActive:  fallbackActive,
		nextRegisterSeq: 1,
		nextRequestSeq:  1,
		scalars:         make(map[string]scalarRegistration),
		groups:          make(map[string]groupRegistration),
	}
}

// FallbackActive reports whether the client is currently operating in
// outside-Crucible fallback mode.
func (c *Client) FallbackActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fallbackActive
}

// NextRegisterSequence returns the next monotonic registration sequence number.
func (c *Client) NextRegisterSequence() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nextRegisterSeq
}

// NextRequestSequence returns the next monotonic choice request sequence number.
func (c *Client) NextRequestSequence() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nextRequestSeq
}

// SetupComplete signals setup-complete to freeze the selectable catalog.
func (c *Client) SetupComplete(ctx context.Context) error {
	return c.runMarker(ctx, "setup-complete", []string{"setup-complete"})
}

// TestDone signals test-done for clean workload termination.
func (c *Client) TestDone(ctx context.Context) error {
	return c.runMarker(ctx, "test-done", []string{"test-done"})
}

// Event emits a diagnostic event marker with optional key=value details.
func (c *Client) Event(ctx context.Context, name string, details map[string]string) error {
	if name == "" {
		return wrapErr("event", "", ErrInvalidArgument, "event name must not be empty")
	}
	keys := make([]string, 0, len(details))
	for k := range details {
		if k == "" || strings.Contains(k, "=") {
			return wrapErr("event", name, ErrInvalidArgument, fmt.Sprintf("invalid event detail key %q", k))
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := make([]string, 0, 2+len(keys))
	args = append(args, "event", name)
	for _, k := range keys {
		args = append(args, k+"="+details[k])
	}
	return c.runMarker(ctx, "event", args)
}

// Coverage emits a semantic coverage marker.
func (c *Client) Coverage(ctx context.Context, point string) error {
	if point == "" {
		return wrapErr("coverage", "", ErrInvalidArgument, "coverage point must not be empty")
	}
	return c.runMarker(ctx, "coverage", []string{"coverage", point})
}

// AssertAlways emits an always assertion marker.
func (c *Client) AssertAlways(ctx context.Context, id, message string, condition bool) error {
	if id == "" {
		return wrapErr("assert-always", "", ErrInvalidArgument, "assertion id must not be empty")
	}
	return c.runMarker(ctx, "assert-always", []string{"always", id, message, boolBit(condition)})
}

// AssertSometimes emits a sometimes assertion marker.
func (c *Client) AssertSometimes(ctx context.Context, id, message string, condition bool) error {
	if id == "" {
		return wrapErr("assert-sometimes", "", ErrInvalidArgument, "assertion id must not be empty")
	}
	return c.runMarker(ctx, "assert-sometimes", []string{"sometimes", id, message, boolBit(condition)})
}

// Reachable emits a reachable assertion marker.
func (c *Client) Reachable(ctx context.Context, id, message string) error {
	if id == "" {
		return wrapErr("reachable", "", ErrInvalidArgument, "assertion id must not be empty")
	}
	return c.runMarker(ctx, "reachable", []string{"reachable", id, message})
}

// Unreachable emits an unreachable violation marker.
func (c *Client) Unreachable(ctx context.Context, id, message string) error {
	if id == "" {
		return wrapErr("unreachable", "", ErrInvalidArgument, "assertion id must not be empty")
	}
	return c.runMarker(ctx, "unreachable", []string{"unreachable", id, message})
}

// RegisterBool registers a boolean selectable and returns its typed handle.
func (c *Client) RegisterBool(
	ctx context.Context,
	id string,
	defaultVal bool,
	opts ...SelectableOption,
) (*BoolSelectable, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return nil, wrapErr("register-bool", id, ErrInvalidArgument, err.Error())
	}
	o := applySelectableOpts(opts)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureUnusedLocked("register-bool", id); err != nil {
		return nil, err
	}
	seq := c.nextRegisterSeq
	if _, _, err := c.execLocked(ctx, "register-bool", id, []string{
		"selectable", "register-bool", strconv.FormatUint(seq, 10), id, strconv.FormatBool(defaultVal),
	}); err != nil {
		return nil, err
	}
	c.nextRegisterSeq = seq + 1
	c.scalars[id] = scalarRegistration{kind: ValueKindBool, defaultBool: defaultVal}
	return &BoolSelectable{id: id, def: defaultVal, required: o.required, client: c}, nil
}

// ChooseBool queries a registered boolean selectable at instance.
func (c *Client) ChooseBool(ctx context.Context, id, instance string) (bool, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return false, wrapErr("choose-bool", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("instance", instance); err != nil {
		return false, wrapErr("choose-bool", id, ErrInvalidArgument, err.Error())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reg, err := c.lookupScalarLocked("choose-bool", id, ValueKindBool)
	if err != nil {
		return false, err
	}
	seq := c.nextRequestSeq
	c.nextRequestSeq = seq + 1
	out, fellBack, err := c.execLocked(ctx, "choose-bool", id, []string{
		"selectable", "choose-bool", strconv.FormatUint(seq, 10), id, instance,
	})
	if err != nil {
		return false, err
	}
	if fellBack {
		return reg.defaultBool, nil
	}
	switch out {
	case "boolean=true":
		return true, nil
	case "boolean=false":
		return false, nil
	default:
		return false, wrapErr("choose-bool", id, ErrInvalidReply, fmt.Sprintf("unexpected boolean reply %q", out))
	}
}

// RegisterU64 registers a stepped unsigned 64-bit integer selectable and
// returns its typed handle. Use WithStep and WithUnit for optional settings.
func (c *Client) RegisterU64(
	ctx context.Context,
	id string,
	min, max, defaultVal uint64,
	opts ...SelectableOption,
) (*U64Selectable, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return nil, wrapErr("register-u64", id, ErrInvalidArgument, err.Error())
	}
	o := applySelectableOpts(opts)
	step := uint64(1)
	if o.stepSet {
		step = o.step
	}
	if err := validateU64Domain(min, max, step, defaultVal); err != nil {
		return nil, wrapErr("register-u64", id, ErrInvalidArgument, err.Error())
	}
	unitArg := o.unit
	if unitArg == "" {
		unitArg = "-"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureUnusedLocked("register-u64", id); err != nil {
		return nil, err
	}
	seq := c.nextRegisterSeq
	if _, _, err := c.execLocked(ctx, "register-u64", id, []string{
		"selectable", "register-u64",
		strconv.FormatUint(seq, 10),
		id,
		strconv.FormatUint(min, 10),
		strconv.FormatUint(max, 10),
		strconv.FormatUint(step, 10),
		strconv.FormatUint(defaultVal, 10),
		unitArg,
	}); err != nil {
		return nil, err
	}
	c.nextRegisterSeq = seq + 1
	c.scalars[id] = scalarRegistration{
		kind:       ValueKindU64,
		defaultU64: defaultVal,
		min:        min,
		max:        max,
		step:       step,
	}
	return &U64Selectable{
		id:       id,
		min:      min,
		max:      max,
		step:     step,
		def:      defaultVal,
		unit:     o.unit,
		required: o.required,
		client:   c,
	}, nil
}

// ChooseU64 queries a registered unsigned 64-bit selectable at instance.
func (c *Client) ChooseU64(ctx context.Context, id, instance string) (uint64, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return 0, wrapErr("choose-u64", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("instance", instance); err != nil {
		return 0, wrapErr("choose-u64", id, ErrInvalidArgument, err.Error())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reg, err := c.lookupScalarLocked("choose-u64", id, ValueKindU64)
	if err != nil {
		return 0, err
	}
	seq := c.nextRequestSeq
	c.nextRequestSeq = seq + 1
	out, fellBack, err := c.execLocked(ctx, "choose-u64", id, []string{
		"selectable", "choose-u64",
		strconv.FormatUint(seq, 10),
		id,
		instance,
		strconv.FormatUint(reg.min, 10),
		strconv.FormatUint(reg.max, 10),
		strconv.FormatUint(reg.step, 10),
	})
	if err != nil {
		return 0, err
	}
	if fellBack {
		return reg.defaultU64, nil
	}
	raw, ok := strings.CutPrefix(out, "u64=")
	if !ok {
		return 0, wrapErr("choose-u64", id, ErrInvalidReply, fmt.Sprintf("unexpected u64 reply %q", out))
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, wrapErr("choose-u64", id, ErrInvalidReply, fmt.Sprintf("invalid u64 reply %q", out))
	}
	if val < reg.min || val > reg.max || (val-reg.min)%reg.step != 0 {
		return 0, wrapErr(
			"choose-u64",
			id,
			ErrInvalidReply,
			fmt.Sprintf("u64=%d outside [%d,%d] step %d", val, reg.min, reg.max, reg.step),
		)
	}
	return val, nil
}

// RegisterDiscrete registers a discrete selectable mapping 64-hex IDs to labels
// and returns its typed handle.
func (c *Client) RegisterDiscrete(
	ctx context.Context,
	id, defaultID string,
	alternatives map[string]string,
	opts ...SelectableOption,
) (*DiscreteSelectable, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return nil, wrapErr("register-discrete", id, ErrInvalidArgument, err.Error())
	}
	normDefault, normAlts, err := validateDiscreteDomain(defaultID, alternatives, false)
	if err != nil {
		return nil, wrapErr("register-discrete", id, ErrInvalidArgument, err.Error())
	}
	o := applySelectableOpts(opts)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureUnusedLocked("register-discrete", id); err != nil {
		return nil, err
	}
	seq := c.nextRegisterSeq
	args := make([]string, 0, 5+len(normAlts))
	args = append(args, "selectable", "register-discrete", strconv.FormatUint(seq, 10), id, normDefault)
	altIDs := make([]string, len(normAlts))
	labelMap := make(map[string]string, len(normAlts))
	for i, alt := range normAlts {
		args = append(args, alt.id+"="+alt.label)
		altIDs[i] = alt.id
		labelMap[alt.id] = alt.label
	}
	if _, _, err := c.execLocked(ctx, "register-discrete", id, args); err != nil {
		return nil, err
	}
	c.nextRegisterSeq = seq + 1
	c.scalars[id] = scalarRegistration{
		kind:         ValueKindDiscrete,
		defaultDisc:  normDefault,
		alternatives: altIDs,
	}
	return &DiscreteSelectable{
		id:       id,
		def:      normDefault,
		labels:   labelMap,
		required: o.required,
		client:   c,
	}, nil
}

// ChooseDiscrete queries a registered discrete selectable and returns its 64-hex ID.
func (c *Client) ChooseDiscrete(ctx context.Context, id, instance string) (string, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return "", wrapErr("choose-discrete", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("instance", instance); err != nil {
		return "", wrapErr("choose-discrete", id, ErrInvalidArgument, err.Error())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reg, err := c.lookupScalarLocked("choose-discrete", id, ValueKindDiscrete)
	if err != nil {
		return "", err
	}
	seq := c.nextRequestSeq
	c.nextRequestSeq = seq + 1
	args := make([]string, 0, 5+len(reg.alternatives))
	args = append(args, "selectable", "choose-discrete", strconv.FormatUint(seq, 10), id, instance)
	args = append(args, reg.alternatives...)
	out, fellBack, err := c.execLocked(ctx, "choose-discrete", id, args)
	if err != nil {
		return "", err
	}
	if fellBack {
		return reg.defaultDisc, nil
	}
	raw, ok := strings.CutPrefix(out, "discrete=")
	if !ok {
		return "", wrapErr("choose-discrete", id, ErrInvalidReply, fmt.Sprintf("unexpected discrete reply %q", out))
	}
	chosen := strings.ToLower(raw)
	for _, allowed := range reg.alternatives {
		if chosen == allowed {
			return chosen, nil
		}
	}
	return "", wrapErr("choose-discrete", id, ErrInvalidReply, fmt.Sprintf("unknown discrete alternative %q", chosen))
}

// RegisterGroup registers an atomic multi-member guest choice group and returns
// its typed handle. Use WithGroupVersion to override the default version 1.
func (c *Client) RegisterGroup(
	ctx context.Context,
	id, node, adapter string,
	members []GroupMember,
	opts ...SelectableOption,
) (*GroupSelectable, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return nil, wrapErr("register-group", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("node", node); err != nil {
		return nil, wrapErr("register-group", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("adapter", adapter); err != nil {
		return nil, wrapErr("register-group", id, ErrInvalidArgument, err.Error())
	}
	if len(members) == 0 {
		return nil, wrapErr("register-group", id, ErrInvalidArgument, "group must contain at least one member")
	}
	o := applySelectableOpts(opts)
	version := uint32(1)
	if o.verSet {
		version = o.version
	}

	seen := make(map[string]struct{}, len(members))
	normalized := make([]GroupMember, len(members))
	specs := make([]string, len(members))
	defaults := make(map[string]GroupValue, len(members))
	for i, member := range members {
		norm, spec, err := member.validateAndRender()
		if err != nil {
			return nil, wrapErr("register-group", id, ErrInvalidArgument, err.Error())
		}
		if _, dup := seen[norm.name]; dup {
			return nil, wrapErr("register-group", id, ErrInvalidArgument, fmt.Sprintf("duplicate group member %q", norm.name))
		}
		seen[norm.name] = struct{}{}
		normalized[i] = norm
		specs[i] = spec
		defaults[norm.name] = norm.defaultValue()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureUnusedLocked("register-group", id); err != nil {
		return nil, err
	}
	seq := c.nextRegisterSeq
	args := make([]string, 0, 7+len(specs))
	args = append(args,
		"selectable", "register-group",
		strconv.FormatUint(seq, 10),
		id, node, adapter, strconv.FormatUint(uint64(version), 10),
	)
	args = append(args, specs...)
	if _, _, err := c.execLocked(ctx, "register-group", id, args); err != nil {
		return nil, err
	}
	c.nextRegisterSeq = seq + 1
	c.groups[id] = groupRegistration{
		node:        node,
		adapter:     adapter,
		version:     version,
		members:     normalized,
		memberSpecs: specs,
		defaults:    defaults,
	}
	return &GroupSelectable{id: id, required: o.required, client: c}, nil
}

// ChooseGroup queries a registered choice group and returns validated member values.
func (c *Client) ChooseGroup(ctx context.Context, id, instance string) (map[string]GroupValue, error) {
	if err := validateIdentifier("selectable id", id); err != nil {
		return nil, wrapErr("choose-group", id, ErrInvalidArgument, err.Error())
	}
	if err := validateIdentifier("instance", instance); err != nil {
		return nil, wrapErr("choose-group", id, ErrInvalidArgument, err.Error())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reg, ok := c.groups[id]
	if !ok {
		if scalar, exists := c.scalars[id]; exists {
			return nil, wrapErr("choose-group", id, ErrKindMismatch, fmt.Sprintf("registered kind is %s", scalar.kind))
		}
		return nil, wrapErr("choose-group", id, ErrUnknownSelectable, "")
	}
	seq := c.nextRequestSeq
	c.nextRequestSeq = seq + 1
	args := make([]string, 0, 8+len(reg.memberSpecs))
	args = append(args,
		"selectable", "choose-group",
		strconv.FormatUint(seq, 10),
		id, instance, reg.node, reg.adapter, strconv.FormatUint(uint64(reg.version), 10),
	)
	args = append(args, reg.memberSpecs...)
	out, fellBack, err := c.execLocked(ctx, "choose-group", id, args)
	if err != nil {
		return nil, err
	}
	if fellBack {
		copyMap := make(map[string]GroupValue, len(reg.defaults))
		for k, v := range reg.defaults {
			copyMap[k] = v
		}
		return copyMap, nil
	}
	return parseGroupReply(id, out, reg.members)
}

// RandomBytes requests width (1..=8) bytes of seeded app-controlled randomness.
// Outside Crucible with fallback enabled, it reads from crypto/rand.
func (c *Client) RandomBytes(ctx context.Context, width int, streamTag string) ([]byte, error) {
	if width < 1 || width > 8 {
		return nil, wrapErr("random-bytes", "", ErrInvalidArgument, fmt.Sprintf("width %d outside 1..=8", width))
	}
	tag := streamTag
	if tag == "" {
		tag = DefaultRandomStreamTag
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out, fellBack, err := c.execLocked(ctx, "random-bytes", "", []string{"get-random", strconv.Itoa(width), tag})
	if err != nil {
		return nil, err
	}
	if fellBack {
		buf := make([]byte, width)
		if _, err := rand.Read(buf); err != nil {
			return nil, wrapErr("random-bytes", "", ErrTransport, fmt.Sprintf("fallback crypto/rand failed: %v", err))
		}
		return buf, nil
	}
	if len(out) != width*2 {
		return nil, wrapErr("random-bytes", "", ErrInvalidReply, fmt.Sprintf("expected %d hex chars, got %q", width*2, out))
	}
	decoded, err := hex.DecodeString(out)
	if err != nil {
		return nil, wrapErr("random-bytes", "", ErrInvalidReply, fmt.Sprintf("invalid hex %q", out))
	}
	return decoded, nil
}

// RandomU64 requests an unsigned 64-bit seeded random integer (little-endian).
func (c *Client) RandomU64(ctx context.Context, streamTag string) (uint64, error) {
	raw, err := c.RandomBytes(ctx, 8, streamTag)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(raw), nil
}

func (c *Client) runMarker(ctx context.Context, op string, args []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _, err := c.execLocked(ctx, op, "", args)
	return err
}

func (c *Client) ensureUnusedLocked(op, id string) error {
	if _, exists := c.scalars[id]; exists {
		return wrapErr(op, id, ErrDuplicateSelectable, "")
	}
	if _, exists := c.groups[id]; exists {
		return wrapErr(op, id, ErrDuplicateSelectable, "")
	}
	return nil
}

func (c *Client) lookupScalarLocked(op, id string, expected ValueKind) (scalarRegistration, error) {
	reg, ok := c.scalars[id]
	if !ok {
		if _, exists := c.groups[id]; exists {
			return scalarRegistration{}, wrapErr(op, id, ErrKindMismatch, "registered kind is group")
		}
		return scalarRegistration{}, wrapErr(op, id, ErrUnknownSelectable, "")
	}
	if reg.kind != expected {
		return scalarRegistration{}, wrapErr(op, id, ErrKindMismatch, fmt.Sprintf("registered kind is %s", reg.kind))
	}
	return reg, nil
}

func (c *Client) execLocked(
	ctx context.Context,
	op, id string,
	args []string,
) (string, bool, error) {
	if c.fallbackActive {
		return "", true, nil
	}
	if c.transport == nil {
		if c.fallback {
			c.fallbackActive = true
			return "", true, nil
		}
		return "", false, wrapErr(op, id, ErrTransport, "crucible-guest binary not found")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if c.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	out, err := c.transport.Exec(ctx, args)
	if err != nil {
		// Propagate caller context cancellation directly instead of silently
		// masking it as outside-Crucible fallback.
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return "", false, wrapErr(op, id, ctx.Err(), err.Error())
		}
		if c.fallback {
			c.fallbackActive = true
			return "", true, nil
		}
		return "", false, wrapErr(op, id, ErrTransport, err.Error())
	}
	return strings.TrimSpace(out), false, nil
}

func applySelectableOpts(opts []SelectableOption) selectableOpts {
	var o selectableOpts
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

func resolveBinary(explicit string, lookupEnv func(string) string) string {
	if explicit != "" {
		return explicit
	}
	if envBin := strings.TrimSpace(lookupEnv("CRUCIBLE_GUEST_BIN")); envBin != "" {
		return envBin
	}
	if pathVal := lookupEnv("PATH"); pathVal != "" {
		for _, dir := range strings.Split(pathVal, string(os.PathListSeparator)) {
			if dir == "" {
				continue
			}
			candidate := dir + string(os.PathSeparator) + "crucible-guest"
			if isExecutableFile(candidate) {
				return candidate
			}
		}
	}
	for _, candidate := range fallbackBinaryCandidates {
		if isExecutableFile(candidate) {
			return candidate
		}
	}
	return ""
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func envDisablesCrucible(lookupEnv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(lookupEnv("CRUCIBLE_GUEST_DISABLE"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func boolBit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func validateIdentifier(field, value string) error {
	if len(value) == 0 || len(value) > identifierMaxBytes {
		return fmt.Errorf("%s %q must be 1..=%d ASCII bytes", field, value, identifierMaxBytes)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		valid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '/' || c == ':'
		if !valid {
			return fmt.Errorf("%s %q contains illegal character %q", field, value, c)
		}
	}
	return nil
}

func validateU64Domain(min, max, step, defaultVal uint64) error {
	if min > max {
		return fmt.Errorf("minimum (%d) exceeds maximum (%d)", min, max)
	}
	if step == 0 {
		return fmt.Errorf("step must be positive")
	}
	if defaultVal < min || defaultVal > max || (defaultVal-min)%step != 0 {
		return fmt.Errorf("default (%d) not in [%d,%d] step %d", defaultVal, min, max, step)
	}
	return nil
}

func validateHex64(field, value string) (string, error) {
	if len(value) != 64 {
		return "", fmt.Errorf("%s must be 64 hex characters", field)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", fmt.Errorf("%s is not valid hex", field)
	}
	return strings.ToLower(value), nil
}

func validateDiscreteDomain(defaultID string, alternatives map[string]string, forGroup bool) (string, []discreteAlt, error) {
	normDefault, err := validateHex64("default id", defaultID)
	if err != nil {
		return "", nil, err
	}
	if len(alternatives) == 0 {
		return "", nil, fmt.Errorf("discrete domain must contain at least one alternative")
	}
	seen := make(map[string]string, len(alternatives))
	for rawID, label := range alternatives {
		normID, err := validateHex64("alternative id", rawID)
		if err != nil {
			return "", nil, err
		}
		if label == "" {
			return "", nil, fmt.Errorf("discrete alternative label must be non-empty")
		}
		if forGroup && strings.ContainsAny(label, "@,=") {
			return "", nil, fmt.Errorf("group discrete label %q must not contain '@', ',', or '='", label)
		}
		if _, dup := seen[normID]; dup {
			return "", nil, fmt.Errorf("duplicate discrete alternative id %s", normID)
		}
		seen[normID] = label
	}
	if _, ok := seen[normDefault]; !ok {
		return "", nil, fmt.Errorf("default id %s is not in alternatives", normDefault)
	}
	ordered := make([]discreteAlt, 0, len(seen))
	for id, label := range seen {
		ordered = append(ordered, discreteAlt{id: id, label: label})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].id < ordered[j].id })
	return normDefault, ordered, nil
}

func parseGroupReply(id, output string, members []GroupMember) (map[string]GroupValue, error) {
	byName := make(map[string]GroupMember, len(members))
	for _, member := range members {
		byName[member.name] = member
	}
	result := make(map[string]GroupValue, len(members))
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, typedVal, ok := strings.Cut(line, "=")
		if !ok {
			return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("malformed line %q", line))
		}
		member, exists := byName[name]
		if !exists {
			return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("unexpected member %q", name))
		}
		if _, dup := result[name]; dup {
			return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("duplicate member %q", name))
		}
		switch member.kind {
		case ValueKindBool:
			switch typedVal {
			case "boolean:true":
				result[name] = GroupValue{Kind: ValueKindBool, boolVal: true}
			case "boolean:false":
				result[name] = GroupValue{Kind: ValueKindBool, boolVal: false}
			default:
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("invalid bool %q", line))
			}
		case ValueKindU64:
			raw, ok := strings.CutPrefix(typedVal, "u64:")
			if !ok {
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("invalid u64 %q", line))
			}
			val, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("invalid u64 %q", line))
			}
			if val < member.min || val > member.max || (val-member.min)%member.step != 0 {
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("member %s=%d outside domain", name, val))
			}
			result[name] = GroupValue{Kind: ValueKindU64, u64Val: val}
		case ValueKindDiscrete:
			raw, ok := strings.CutPrefix(typedVal, "discrete:")
			if !ok {
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("invalid discrete %q", line))
			}
			chosen := strings.ToLower(raw)
			matched := false
			for _, alt := range member.alternatives {
				if alt.id == chosen {
					matched = true
					break
				}
			}
			if !matched {
				return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("member %s=%s outside domain", name, chosen))
			}
			result[name] = GroupValue{Kind: ValueKindDiscrete, discVal: chosen}
		}
	}
	if len(result) != len(byName) {
		return nil, wrapErr("choose-group", id, ErrInvalidReply, fmt.Sprintf("returned %d of %d members", len(result), len(byName)))
	}
	return result, nil
}
