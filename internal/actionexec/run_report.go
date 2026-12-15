package actionexec

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const (
	runOutputLimit = approval.MaxRunOutputBytes
	maxReportLine  = 4 << 20
	maxReportText  = 32_000
)

type runReport struct {
	text, problem, sessionID string
	spendUSD                 float64
	// message is the final assistant message before it is capped, for a loop's own parse in
	// memory (DEC-102), or "" when any event line was skipped or unreadable; refused is an
	// OpenCode error naming a provider or model refusal.
	message string
	refused bool
}

// providerRefusals are the OpenCode error names a loop reads as the provider refusing the model.
var providerRefusals = []string{"ProviderModelNotFoundError", "ModelNotFoundError", "ProviderNotFoundError", "ProviderAuthError", "ProviderInitError"}

func readRunReport(f *os.File, size int64) runReport {
	src := &countingReader{r: io.NewSectionReader(f, 0, size)}
	report := parseRunReport(src)
	if src.n != size {
		report.message = "" // the loop parses only a clean read of the whole captured output
	}
	return report
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// RecoverRunSession reads retained output after the startup sweep. The journal has checked
// runDir. A missing or unsafe file does not prevent recovery from closing the interrupted run.
func RecoverRunSession(runDir string) string {
	out, err := approval.OpenPrivate(filepath.Join(runDir, "output"), os.O_RDONLY)
	if err != nil {
		return ""
	}
	defer out.Close()
	stderr, err := approval.OpenPrivate(filepath.Join(runDir, "errors"), os.O_RDONLY)
	if err != nil {
		return ""
	}
	defer stderr.Close()
	files := &supervisor.OutputFiles{Stdout: out, Stderr: stderr}
	sizes, problem := outputSizes(files)
	if problem != "" {
		return ""
	}
	report := readRunReport(out, sizes[0])
	if current, problem := outputSizes(files); problem != "" || current != sizes {
		return ""
	}
	return report.sessionID
}

func parseRunReport(src io.Reader) runReport {
	type part struct{ id, text string }
	type message struct {
		parts []part
		index map[string]int
	}
	messages := make(map[string]*message)
	chargedSteps := make(map[string]bool)
	var last *message
	var report runReport
	var invalidSpend, invalidSession bool
	r := bufio.NewReaderSize(src, 64<<10)
	var line []byte
	var skipping bool
	complete := true // every event line was read whole and parsed
	for {
		b, err := r.ReadSlice('\n')
		if len(line)+len(b) > maxReportLine {
			skipping, complete = true, false
		}
		if !skipping {
			line = append(line, b...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if !skipping && len(line) > 0 {
			var event struct {
				Type      string
				SessionID json.RawMessage `json:"sessionID"`
				Part      struct {
					ID, MessageID, Text string
					Cost                json.RawMessage
				}
				Error struct {
					Name, Message string
					Data          struct{ Message string }
				}
			}
			if json.Unmarshal(line, &event) != nil && len(bytes.TrimSpace(line)) != 0 {
				complete = false
			} else if len(bytes.TrimSpace(line)) != 0 {
				if event.Type != "" && len(event.SessionID) != 0 && !invalidSession {
					var id string
					if json.Unmarshal(event.SessionID, &id) != nil || !approval.ValidRunSessionID(id) || report.sessionID != "" && report.sessionID != id {
						// Never pick between conflicting or malformed session IDs in one stream.
						report.sessionID, invalidSession = "", true
					} else {
						report.sessionID = id
					}
				}
				switch event.Type {
				case "text":
					p := event.Part
					if p.MessageID == "" || p.ID == "" {
						break
					}
					m := messages[p.MessageID]
					if m == nil {
						m = &message{index: make(map[string]int)}
						messages[p.MessageID] = m
					}
					if i, ok := m.index[p.ID]; ok {
						m.parts[i].text = p.Text
					} else {
						m.index[p.ID] = len(m.parts)
						m.parts = append(m.parts, part{p.ID, p.Text})
					}
					last = m
				case "error":
					report.problem = firstText(event.Error.Message, event.Error.Data.Message, event.Error.Name)
					report.refused = report.refused || slices.Contains(providerRefusals, event.Error.Name)
				case "step_finish":
					p := event.Part
					if invalidSpend || p.ID == "" {
						break
					}
					// ParseFloat returns infinity alongside a range error for overflowing JSON numbers.
					cost, err := strconv.ParseFloat(string(p.Cost), 64)
					if math.IsInf(cost, 0) || cost > approval.MaxRunSpendUSD {
						invalidSpend = true
						break
					}
					// OpenCode can emit zero as a fallback when no cost is known.
					if !chargedSteps[p.ID] && err == nil && cost > 0 {
						chargedSteps[p.ID] = true
						report.spendUSD += cost
						invalidSpend = report.spendUSD > approval.MaxRunSpendUSD
					}
				}
			}
		}
		line, skipping = line[:0], false
		if err != nil {
			if !errors.Is(err, io.EOF) {
				complete = false // a read that failed may have lost the final message
			}
			break
		}
	}
	if last != nil {
		var text strings.Builder
		for _, p := range last.parts {
			// The projected part emitted at idle continues the preceding text part.
			if text.Len() > 0 && !(strings.HasPrefix(p.id, "prt_") && strings.Contains(p.id, "_text-")) {
				text.WriteString("\n\n")
			}
			text.WriteString(p.text)
		}
		// The loop parses the raw message, so a blank first line is never trimmed into a verdict;
		// only the displayed report is trimmed and capped.
		report.message = text.String()
		report.text = capReport(strings.TrimSpace(report.message))
	}
	if !complete {
		// A skipped or unreadable event could have been the final message: the loop gets no
		// message to parse, so its verdict is unreadable, never an earlier message's.
		report.message = ""
	}
	report.problem = capReport(report.problem)
	if invalidSpend {
		report.spendUSD = 0
	}
	return report
}

func capReport(text string) string {
	text = approval.RedactRunSessionIDs(text)
	n := utf8.RuneCountInString(text)
	if n <= maxReportText {
		return text
	}
	note := fmt.Sprintf("[Beacon kept the last part of a longer report: %d characters in all.]\n\n", n)
	return note + tailRunes(text, maxReportText-utf8.RuneCountInString(note))
}

func tailRunes(s string, n int) string {
	i := len(s)
	for ; n > 0 && i > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
	}
	return s[i:]
}

func errorTail(f *os.File, size int64) string {
	start := max(0, size-(64<<10))
	b, _ := io.ReadAll(io.NewSectionReader(f, start, size-start))
	return tailRunes(approval.RedactRunSessionIDs(strings.TrimSpace(strings.ToValidUTF8(string(b), "�"))), 4000)
}

func firstText(values ...string) string {
	for _, s := range values {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
