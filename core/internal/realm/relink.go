package realm

import (
	"context"
	"errors"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/topology"
	"strconv"
)

func Relink(ctx context.Context, ctl service.Controller, a topology.RealmUpdateAction) error {
	l, e := acquireLock(ctx)
	if e != nil {
		return e
	}
	defer l.Close()
	if e = requireInstalled(); e != nil {
		return e
	}
	rules, e := Rules()
	if e != nil {
		return e
	}
	for _, r := range rules {
		if r.ID != a.Rule {
			continue
		}
		v := r.Values
		if v["RULE_RHOST"] != a.OldHost || v["RULE_RPORT"] != strconv.Itoa(a.TargetPort) || (v["RULE_SEND_PROXY"] == "1") != a.SendProxy || v["RULE_ENABLED"] != "1" {
			return errors.New("relay baseline changed")
		}
		ids, e := applyChanges(ctx, ctl, []Change{{Action: "edit", ID: r.ID, Fields: map[string]string{"RULE_RHOST": a.TargetHost}}}, nil, nil)
		if e != nil && len(ids) > 0 {
			_, undo := applyChanges(context.WithoutCancel(ctx), ctl, []Change{{Action: "edit", ID: r.ID, Fields: map[string]string{"RULE_RHOST": a.OldHost}}}, nil, nil)
			return errors.Join(e, undo)
		}
		return e
	}
	return errors.New("unknown relay")
}
