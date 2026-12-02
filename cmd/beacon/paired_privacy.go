package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/seal"
)

func defaultPairedOwnerList() seal.OwnerList {
	o := seal.OwnerList{
		Senders: strings.Fields("rippling.com gusto.com justworks.com trinet.com adp.com deel.com carta.com pulley.com docusign.net dropboxsign.com checkr.com mercury.com brex.com svb.com guideline.com"),
		Labels:  strings.Fields("Confidential HR Legal Board Investors Payroll Finance"),
	}
	for _, word := range strings.Split("salary|compensation|payroll|pay stub|W-2|W-4|1099|I-9|offer letter|termination|severance|PIP|performance improvement plan|background check|FMLA|medical leave|leave of absence|harassment|discrimination|investigation|privileged|attorney-client|legal hold|subpoena|litigation|lawsuit|settlement|cease and desist|board meeting|board deck|board minutes|written consent|term sheet|cap table|409A|option grant|83(b)|wire instructions|routing number|due diligence|data room|verification code|password reset|one-time code|H-1B|visa", "|") {
		o.Words = append(o.Words, seal.Word{Text: word, Exact: word == "PIP"})
	}
	return o
}

const privateDomainsPrompt = "Extra private sender domains (law firm, bank, accountant; comma or space separated, Enter to skip): "

var privateDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Seed an empty list in the candidate config only; enrollment or reconsent publishes it after confirmation.
func (a *app) pairedPrivacy(cfg *config.Config, in *bufio.Reader) error {
	if !cfg.Seal.Owner.Empty() {
		return nil
	}
	list := defaultPairedOwnerList()
	if a.pairHasTerminal() {
		fmt.Fprintln(a.stderr, "When personal items match the private list, Beacon seals them for you alone, not for your assistant.")
		fmt.Fprint(a.stderr, privateDomainsPrompt)
		line, err := in.ReadSlice('\n')
		if err != nil && err != io.EOF {
			return errors.New("could not read the private domains; nothing was saved")
		}
		for _, domain := range strings.FieldsFunc(strings.ToLower(string(line)), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			if strings.Contains(domain, "@") {
				return errors.New("enter private sender domains, not email addresses; nothing was saved")
			}
			if len(domain) > 253 || !privateDomainPattern.MatchString(domain) || net.ParseIP(domain) != nil {
				return errors.New("enter valid private sender domains; nothing was saved")
			}
			if !slices.Contains(list.Senders, domain) {
				list.Senders = append(list.Senders, domain)
			}
		}
	}
	if err := list.Validate(); err != nil {
		return errors.New("the private list contains an invalid domain; nothing was saved")
	}
	cfg.Seal.Owner = list
	return nil
}
