package main

import (
	"context"
	"encoding/json"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const sessionFYIBudget = 400

func sessionReleaseFYIs(ctx context.Context, reader playbookReader) approval.Object {
	if reader.dir == "" || reader.binding.Origin == "" {
		return nil
	}
	org, err := localstate.Load(reader.dir)
	if err != nil {
		return sessionUnavailable()
	}
	b, err := actsocket.Call(ctx, reader.dir, approval.Object{
		"op": "playbook-fyis", "signal_origin": reader.binding.Origin, "person_id": reader.binding.Person,
	}, 0)
	var reply struct {
		FYIs   []approval.ReleaseFYI `json:"fyis"`
		Origin string                `json:"review_origin"`
	}
	if err != nil || json.Unmarshal(b, &reply) != nil || reply.Origin != org.URL() || reply.FYIs == nil || len(reply.FYIs) > 50 {
		return sessionUnavailable()
	}
	if len(reply.FYIs) == 0 {
		return nil
	}
	items := make([]approval.Object, 0, len(reply.FYIs))
	for _, fyi := range reply.FYIs {
		if !fyi.Valid() {
			return sessionUnavailable()
		}
		items = append(items, approval.Object{"scope": fyi.Scope, "release": fyi.Release, "released_at": fyi.ReleasedAt,
			"review_url": org.URL() + approval.ReleaseFYIPath + "#" + fyi.ID})
	}
	out := approval.Object{}
	sessionPutList(out, "items", items, sessionFYIBudget, len(items) == 50)
	return out
}
