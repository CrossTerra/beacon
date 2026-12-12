package actionexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/go-json-experiment/json/jsontext"
)

var hubPlaceholder = regexp.MustCompile(`\[[^\[\]\r\n]{1,200}\]`)

type hubSpan struct {
	start, end int
	value      string
	index      int
}

// The strict token reader rejects duplicate keys and invalid UTF-8 without interpreting unknown fields.
// Offsets let edits preserve the original bytes of every unmodified JSON value.
func scanHubStrings(raw []byte, visit func(hubSpan, bool)) bool {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	var walk func(int, bool, bool) bool
	walk = func(depth int, inContent, htmlKey bool) bool {
		if depth > 64 {
			return false
		}
		switch d.PeekKind() {
		case '{', '[':
			open, err := d.ReadToken()
			if err != nil {
				return false
			}
			end := jsontext.Kind(']')
			if open.Kind() == '{' {
				end = '}'
			}
			for d.PeekKind() != end {
				var key string
				if end == '}' {
					k, err := d.ReadToken()
					if err != nil || k.Kind() != '"' {
						return false
					}
					key = k.String()
				}
				if !walk(depth+1, inContent || depth == 0 && key == "content" && d.PeekKind() == '{', inContent && key == "html") {
					return false
				}
			}
			_, err = d.ReadToken()
			return err == nil
		case '"':
			r, err := d.ReadValue()
			if err != nil {
				return false
			}
			end := int(d.InputOffset())
			var value string
			if json.Unmarshal(r, &value) != nil {
				return false
			}
			visit(hubSpan{start: end - len(r), end: end, value: value}, htmlKey)
			return true
		default:
			_, err := d.ReadValue()
			return err == nil
		}
	}
	if d.PeekKind() != '{' || !walk(0, false, false) {
		return false
	}
	_, err := d.ReadToken()
	return err == io.EOF
}

// A key name alone cannot prove text context. Accept conventional, quoted-attribute
// HTML only, and fail closed for raw text, foreign elements and template syntax.
func hubTextSpan(raw string, start, length int) bool {
	if strings.Contains(raw, "{{") || strings.Contains(raw, "{%") || strings.Contains(raw, "{#") {
		return false
	}
	d := xml.NewDecoder(strings.NewReader(raw))
	d.Entity = xml.HTMLEntity
	match := false
	for {
		from := int(d.InputOffset())
		t, err := d.RawToken()
		if err == io.EOF {
			return match
		}
		if err != nil {
			return false
		}
		switch v := t.(type) {
		case xml.StartElement:
			switch strings.ToLower(v.Name.Local) {
			case "script", "style", "textarea", "title", "xmp", "iframe", "plaintext", "noscript", "noembed", "noframes", "svg", "math", "template", "listing":
				return false
			}
		case xml.CharData:
			if start >= from && start+length <= int(d.InputOffset()) && !strings.HasPrefix(raw[from:], "<![CDATA[") {
				match = true
			}
		case xml.Directive, xml.ProcInst:
			return false
		}
	}
}

func hubEscaped(s string) string {
	return strings.NewReplacer("\r\n", "<br>", "\n", "<br>", "\r", "<br>", "{", "&#123;", "}", "&#125;").Replace(html.EscapeString(s))
}

func hubContentEdit(raw []byte, d approval.HubSpotDraftParams, warning bool) (json.RawMessage, []string, error) {
	replacements := d.Replacements
	found := make([]hubSpan, len(replacements))
	invalid := false
	leftover := map[string]bool{}
	ok := scanHubStrings(raw, func(span hubSpan, rich bool) {
		for i, r := range replacements {
			at := strings.Index(span.value, r.Find)
			if at < 0 {
				continue
			}
			if !rich || found[i].end != 0 || strings.Contains(span.value[at+1:], r.Find) || !hubTextSpan(span.value, at, len(r.Find)) {
				invalid = true
				continue
			}
			span.index = at
			found[i] = span
		}
		if warning && rich {
			for _, value := range hubPlaceholder.FindAllString(span.value, -1) {
				if !slices.ContainsFunc(replacements, func(r approval.HubSpotReplacement) bool { return r.Find == value }) {
					leftover[value] = true
				}
			}
		}
	})
	if !ok || invalid || len(leftover) > 100 {
		return nil, nil, refusal("placeholder_unsupported")
	}
	type edit struct{ start, index int }
	order := make([]edit, len(found))
	for i, span := range found {
		if span.end == 0 {
			return nil, nil, refusal("placeholder_unsupported")
		}
		order[i] = edit{span.start, i}
	}
	slices.SortFunc(order, func(a, b edit) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return found[a.index].index - found[b.index].index
	})
	var updated []byte
	last := 0
	for i := 0; i < len(order); {
		span := found[order[i].index]
		updated = append(updated, raw[last:span.start]...)
		var value strings.Builder
		pos := 0
		for i < len(order) && order[i].start == span.start {
			k := order[i].index
			at := found[k].index
			if at < pos {
				return nil, nil, refusal("placeholder_unsupported")
			}
			value.WriteString(span.value[pos:at])
			value.WriteString(hubEscaped(replacements[k].Text))
			pos = at + len(replacements[k].Find)
			i++
		}
		value.WriteString(span.value[pos:])
		encoded, _ := json.Marshal(value.String())
		updated = append(updated, encoded...)
		last = span.end
	}
	if len(order) == 0 {
		updated = raw
	} else {
		updated = append(updated, raw[last:]...)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(updated, &result); err != nil || len(result["content"]) == 0 || result["content"][0] != '{' {
		return nil, nil, refusal("placeholder_unsupported")
	}
	// Prevent a replacement from reintroducing a requested find, including across edit boundaries.
	if !scanHubStrings(result["content"], func(s hubSpan, _ bool) {
		for _, r := range replacements {
			invalid = invalid || strings.Contains(s.value, r.Find)
		}
	}) || invalid {
		return nil, nil, refusal("placeholder_unsupported")
	}
	warnings := make([]string, 0, len(leftover))
	for value := range leftover {
		warnings = append(warnings, value)
	}
	slices.Sort(warnings)
	return result["content"], warnings, nil
}

// Compare complete content, ignoring only JSON whitespace, object order and spellings of string escapes.
// Keeping json.Number avoids rounding opaque provider values.
func hubContentHash(raw json.RawMessage) string {
	if len(raw) == 0 || raw[0] != '{' || !jsontext.Value(raw).IsValid() {
		return ""
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value any
	if d.Decode(&value) != nil {
		return ""
	}
	b, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
