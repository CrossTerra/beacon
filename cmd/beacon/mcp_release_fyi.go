package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const sessionFYIBudget = 400

func sessionReleaseFYIs(ctx context.Context, reader playbookReader) approval.Object {
	if reader.dir == "" || reader.binding.Origin == "" {
		return sessionUnavailable()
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
		return approval.Object{"items": []approval.Object{}}
	}
	items := make([]approval.Object, 0, len(reply.FYIs))
	for _, fyi := range reply.FYIs {
		if !fyi.Valid() {
			return sessionUnavailable()
		}
		items = append(items, approval.Object{"id": fyi.ID, "title": fmt.Sprintf("%s release %d", fyi.Scope, fyi.Release)})
	}
	out := approval.Object{"review_url": org.URL() + approval.ReleaseFYIPath}
	sessionPutList(out, "items", items, sessionFYIBudget, len(items) == 50)
	return out
}
