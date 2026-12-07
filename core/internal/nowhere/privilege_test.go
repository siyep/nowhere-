package nowhere

import (
	"context"
	"errors"
	"testing"

	"github.com/siyep/nowhere-/core/internal/service"
)

func TestIsPrivilegeStartFailure(t *testing.T) {
	ctx := context.Background()
	ctl := service.Controller{Init: "none"}
	if !isPrivilegeStartFailure(ctx, ctl, errors.New("listen tcp :443: bind: permission denied")) {
		t.Fatalf("expected permission denied to match")
	}
	if !isPrivilegeStartFailure(ctx, ctl, errors.New("status=218/CAPABILITIES")) {
		t.Fatalf("expected CAPABILITIES failure to match")
	}
	if isPrivilegeStartFailure(ctx, ctl, errors.New("exit status 1")) {
		t.Fatalf("generic exit status 1 must not trigger root fallback")
	}
	if isPrivilegeStartFailure(ctx, ctl, nil) {
		t.Fatalf("nil error must not match")
	}
}
