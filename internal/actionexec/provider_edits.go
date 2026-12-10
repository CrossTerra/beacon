package actionexec

import (
	"encoding/json"
	"errors"
	"strings"
)

type providerDocument map[string]json.RawMessage

func (c ProviderConfig) document() (providerDocument, error) {
	doc := make(providerDocument)
	if c.invalid || (c.Status != "absent" && json.Unmarshal(c.body, &doc) != nil) {
		return nil, errSettings
	}
	return doc, nil
}

func (d providerDocument) check() ProviderConfig {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return CheckProviderConfig(nil)
	}
	return CheckProviderConfig(append(b, '\n'))
}

// EditWorkflow edits the on-disk section, not the runtime projection which drops
// a broken section. Unrelated entries must survive the edit and still validate.
// An explicit whole-section removal also works when entries cannot be identified.
func (c ProviderConfig) EditWorkflow(repo, file string, replacement *WorkflowSettings, all bool) (next ProviderConfig, replaced bool, err error) {
	doc, err := c.document()
	if err != nil {
		return next, false, err
	}
	var github providerDocument
	if c.settings.GitHub == nil || json.Unmarshal(doc["github"], &github) != nil {
		return next, false, errors.New("configure a GitHub binding first")
	}
	const key = "workflow_dispatch"
	if all {
		delete(github, key)
	} else {
		var entries []json.RawMessage
		if raw := github[key]; raw != nil && (json.Unmarshal(raw, &entries) != nil || entries == nil) {
			return next, false, errors.New("the workflow section is not an array; use beacon provider remove workflow --all or edit the file")
		}
		edited := make([]json.RawMessage, 0, len(entries)+1)
		for _, raw := range entries {
			var identity providerDocument
			var entryRepo, entryFile string
			if json.Unmarshal(raw, &identity) != nil || json.Unmarshal(identity["repo"], &entryRepo) != nil ||
				json.Unmarshal(identity["workflow"], &entryFile) != nil ||
				!strings.EqualFold(repo, entryRepo) || file != entryFile {
				edited = append(edited, raw)
				continue
			}
			if !replaced && replacement != nil {
				b, _ := json.Marshal(replacement)
				edited = append(edited, b)
			}
			replaced = true // remove duplicate copies of the same entry too
		}
		if !replaced {
			if replacement == nil {
				return next, false, errors.New("workflow entry not found; use beacon provider remove workflow --all to clear the section")
			}
			b, _ := json.Marshal(replacement)
			edited = append(edited, b)
		}
		if len(edited) == 0 {
			delete(github, key)
		} else {
			github[key], _ = json.Marshal(edited)
		}
	}
	doc["github"], _ = json.Marshal(github)
	return doc.check(), replaced, nil
}
