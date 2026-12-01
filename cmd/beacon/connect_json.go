package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errConnectJSON = errors.New("unsupported JSON configuration")

type connectJSONSpan struct{ start, end, comma int }

func (s connectJSONSpan) remove(data []byte) []byte {
	out := make([]byte, 0, len(data))
	switch {
	case s.comma < 0:
		out = append(out, data[:s.start]...)
		return append(out, data[s.end:]...)
	case s.comma < s.start:
		out = append(out, data[:s.comma]...)
		out = append(out, data[s.comma+1:s.start]...)
		return append(out, data[s.end:]...)
	default:
		out = append(out, data[:s.start]...)
		out = append(out, data[s.end:s.comma]...)
		return append(out, data[s.comma+1:]...)
	}
}

// Comments and trailing commas are blanked without changing offsets. The
// standard decoder validates structure, including adjacent/leading commas.
func connectJSONC(data []byte) ([]byte, map[int]int, error) {
	clean := bytes.Clone(data)
	trailing := make(map[int]int) // closing delimiter offset -> trailing comma offset
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case '/':
			if i+1 == len(data) {
				break
			}
			start := i
			switch data[i+1] {
			case '/':
				for i += 2; i < len(data) && data[i] != '\n' && data[i] != '\r'; i++ {
				}
				i--
			case '*':
				end := bytes.Index(data[i+2:], []byte("*/"))
				if end < 0 {
					return nil, nil, errConnectJSON
				}
				i += end + 3
			default:
				continue
			}
			for j := start; j <= i; j++ {
				clean[j] = ' '
			}
		}
	}
	var previous byte
	for i := 0; i < len(clean); i++ {
		b := clean[i]
		if connectJSONSpace(b) {
			continue
		}
		if b == '"' {
			for i++; i < len(clean) && clean[i] != '"'; i++ {
				if clean[i] == '\\' {
					i++
				}
			}
		} else if b == ',' && previous != 0 && previous != '[' && previous != '{' && previous != ',' && previous != ':' {
			end := connectJSONSkip(clean, i+1)
			if end < len(clean) && (clean[end] == '}' || clean[end] == ']') {
				clean[i] = ' '
				trailing[end] = i
			}
		}
		previous = b
	}
	return clean, trailing, nil
}

func connectJSONSpace(b byte) bool { return b == ' ' || b == '\r' || b == '\n' || b == '\t' }

func connectJSONSkip(data []byte, i int) int {
	for i < len(data) && connectJSONSpace(data[i]) {
		i++
	}
	return i
}

type connectJSONReader struct {
	dec       *json.Decoder
	data      []byte
	trailing  map[int]int
	locations connectJSONLocations
}

type connectJSONLocations struct {
	spans                  map[bool]connectJSONSpan // true: legacy mcp.signal
	rootEnd, mcpServersEnd int                      // after last member, or just after opening brace
}

func parseConnectJSON(f connectFile, jsonc bool) (connectObject, connectJSONLocations, error) {
	bad := f.problem("cannot safely parse config; fix it in the app or your editor and retry")
	if f.info == nil && f.data == nil {
		return connectObject{}, connectJSONLocations{}, nil
	}
	data := f.data
	var trailing map[int]int
	if !utf8.Valid(data) {
		return nil, connectJSONLocations{}, bad
	}
	if jsonc {
		var err error
		data, trailing, err = connectJSONC(data)
		if err != nil {
			return nil, connectJSONLocations{}, bad
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	r := connectJSONReader{dec: dec, data: data, trailing: trailing,
		locations: connectJSONLocations{spans: make(map[bool]connectJSONSpan)}}
	x, err := r.value(nil, 0)
	m, ok := x.(map[string]any)
	if err != nil || !ok {
		return nil, connectJSONLocations{}, bad
	}
	if _, err := r.dec.Token(); err != io.EOF {
		return nil, connectJSONLocations{}, bad
	}
	return m, r.locations, nil
}

func (r *connectJSONReader) value(path []string, depth int) (any, error) {
	if depth > 256 {
		return nil, errConnectJSON
	}
	t, err := r.dec.Token()
	if err != nil {
		return nil, errConnectJSON
	}
	switch t {
	case json.Delim('{'):
		m := make(connectObject)
		end := int(r.dec.InputOffset())
		for r.dec.More() {
			start := connectJSONSkip(r.data, int(r.dec.InputOffset()))
			previousComma := -1
			if r.data[start] == ',' {
				previousComma = start
				start = connectJSONSkip(r.data, start+1)
			}
			key, err := r.dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, errConnectJSON
			}
			if _, duplicate := m[name]; duplicate {
				return nil, errConnectJSON
			}
			m[name], err = r.value(append(path, name), depth+1)
			if err != nil {
				return nil, errConnectJSON
			}
			end = int(r.dec.InputOffset())
			legacy := slices.Equal(path, []string{"mcp"})
			if name == "signal" && (legacy || slices.Equal(path, []string{"mcp", "servers"})) {
				comma := connectJSONSkip(r.data, end)
				if trailing, ok := r.trailing[comma]; ok {
					comma = trailing
				} else if comma >= len(r.data) || r.data[comma] != ',' {
					comma = previousComma
				}
				r.locations.spans[legacy] = connectJSONSpan{start, end, comma}
			}
		}
		if close, err := r.dec.Token(); err != nil || close != json.Delim('}') {
			return nil, errConnectJSON
		}
		if len(path) == 0 {
			r.locations.rootEnd = end
		} else if len(path) == 1 && path[0] == "mcpServers" {
			r.locations.mcpServersEnd = end
		}
		return m, nil
	case json.Delim('['):
		a := []any{}
		for r.dec.More() {
			x, err := r.value(append(path, ""), depth+1)
			if err != nil {
				return nil, errConnectJSON
			}
			a = append(a, x)
		}
		if end, err := r.dec.Token(); err != nil || end != json.Delim(']') {
			return nil, errConnectJSON
		}
		return a, nil
	default:
		if n, ok := t.(json.Number); ok {
			return canonicalConnectNumber(n)
		}
		return t, nil
	}
}

// Compare numbers by value (e.g. 2.0 and 2), without rounding differently
// spelled large integers to the same float or expanding huge exponents.
func canonicalConnectNumber(n json.Number) (json.Number, error) {
	digits, exponent, hasExponent := strings.Cut(strings.ToLower(string(n)), "e")
	var power int64
	if hasExponent {
		var err error
		power, err = strconv.ParseInt(exponent, 10, 32)
		if err != nil {
			return "", errConnectJSON
		}
	}
	sign := ""
	if strings.HasPrefix(digits, "-") {
		sign, digits = "-", digits[1:]
	}
	whole, fraction, _ := strings.Cut(digits, ".")
	digits = strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", nil
	}
	trimmed := strings.TrimRight(digits, "0")
	power += int64(len(digits) - len(trimmed) - len(fraction))
	return json.Number(sign + trimmed + "e" + strconv.FormatInt(power, 10)), nil
}
