package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
)

// TestExecuteContainerStep_StopsItsCapsule asserts that the capsule of a step
// has stopped when the step returns, long before the end of the lane, and that
// the run has read its records.
func TestExecuteContainerStep_StopsItsCapsule(t *testing.T) {
	rc := newTestRC(t, &mockEngine{imageExistsRV: true})
	rc.runtime = runtimeForSteps(t, "step1")
	rc.trust.ca = "ca-volume"
	ca, err := transport.New("capsule-stop-test")
	if err != nil {
		t.Fatalf("transport.New: %v", err)
	}
	t.Cleanup(func() { testutil.CloseLog(t, ca, "test CA") })
	dialer := testutil.StartDoTResolver(t, netip.MustParseAddr("127.0.0.1"))
	caps, err := capsule.New("step1", nil, nil, rc.front.Addr().Port(), "", ca, dialer)
	if err != nil {
		t.Fatalf("capsule.New: %v", err)
	}
	if err := caps.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	rc.capsules = map[primitive.Identifier]*capsule.NetworkCapsule{"step1": caps}
	step := &lane.Step{
		ID:    "step1",
		Image: primitive.ImageRefPtr("images.example.com/img@" + testFullDigest),
		Args:  []string{"true"},
		Env:   map[string]string{},
	}

	if err := rc.executeContainerStep(context.Background(), step, "step1", "step1", stepInputs{}); err != nil {
		t.Fatalf("executeContainerStep: %v", err)
	}
	if err := caps.Start(context.Background()); !errors.Is(err, capsule.ErrCapsuleClosed) {
		t.Errorf("Start after the step = %v, want %v", err, capsule.ErrCapsuleClosed)
	}
	if _, ok := rc.runtime.Network("step1"); !ok {
		t.Error("the step has no network records")
	}
}
