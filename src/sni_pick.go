package main

// Manual SNI selection by code.
//
// After a scan the domains are shown fastest-first, each with a code (its row
// number) and its TLS handshake time. The operator types the codes they want,
// in the order they want them used: "2 5 7", "2,5,7", "1-4 8", "auto" (the
// best N) or "all" (every working domain). Persian/Arabic digits and
// separators are accepted. Failed domains keep their code in the list but
// cannot be selected. Nothing is saved until the operator confirms the exact
// list, and cancelling (q / Ctrl-D) leaves the previous list untouched.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var errPickCancelled = errors.New("cancelled")

// normalizePickInput maps Persian/Arabic digits and separators to ASCII so a
// selection typed on a Persian keyboard parses the same way.
func normalizePickInput(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '۰' && r <= '۹': // Persian digits
			b.WriteRune('0' + (r - '۰'))
		case r >= '٠' && r <= '٩': // Arabic-Indic digits
			b.WriteRune('0' + (r - '٠'))
		case r >= '０' && r <= '９': // fullwidth digits
			b.WriteRune('0' + (r - '０'))
		case r == '،': // Arabic comma
			b.WriteRune(',')
		case r == '؛': // Arabic semicolon
			b.WriteRune(';')
		case r == '–' || r == '—' || r == '−': // en/em dash, minus
			b.WriteRune('-')
		default:
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}

func pickTokens(s string) []string {
	return strings.FieldsFunc(normalizePickInput(s), func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '/'
	})
}

func isCancelToken(tok string) bool {
	return tok == "q" || tok == "quit" || tok == "cancel" || tok == "exit"
}

// codeHost resolves one 1-based scan code to a working host.
func codeHost(res []scanResult, code int) (string, error) {
	if code < 1 || code > len(res) {
		return "", fmt.Errorf("code %d does not exist (codes are 1-%d)", code, len(res))
	}
	r := res[code-1]
	if r.err != nil {
		return "", fmt.Errorf("code %d (%s) failed the scan and cannot be selected", code, r.host)
	}
	return r.host, nil
}

// parseCodeSelection parses a multi-code selection against a scan result.
// The returned list keeps the operator's order, with duplicates removed.
func parseCodeSelection(input string, res []scanResult, autoN int) ([]string, error) {
	toks := pickTokens(input)
	if len(toks) == 0 {
		return nil, errors.New("type at least two codes, e.g. 2 5 7 (or auto / all / q)")
	}
	if len(toks) == 1 {
		switch {
		case isCancelToken(toks[0]):
			return nil, errPickCancelled
		case toks[0] == "auto":
			return bestN(res, autoN), nil
		case toks[0] == "all":
			var out []string
			for _, r := range res {
				if r.err == nil {
					out = append(out, r.host)
				}
			}
			return out, nil
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(code int) error {
		h, err := codeHost(res, code)
		if err != nil {
			return err
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
		return nil
	}
	for _, tok := range toks {
		if isCancelToken(tok) {
			return nil, errPickCancelled
		}
		if lo, hi, ok := strings.Cut(tok, "-"); ok {
			a, errA := strconv.Atoi(lo)
			b, errB := strconv.Atoi(hi)
			if errA != nil || errB != nil || lo == "" || hi == "" {
				return nil, fmt.Errorf("%q is not a code or range (example: 1-4)", tok)
			}
			step := 1
			if b < a {
				step = -1
			}
			for code := a; ; code += step {
				if err := add(code); err != nil {
					return nil, err
				}
				if code == b {
					break
				}
			}
			continue
		}
		code, err := strconv.Atoi(tok)
		if err != nil {
			return nil, fmt.Errorf("%q is not a code (example: 2 5 7, or 1-4 8)", tok)
		}
		if err := add(code); err != nil {
			return nil, err
		}
	}
	if len(out) < 2 {
		return nil, errors.New("choose at least two different SNIs for rotation (for a single SNI use Fixed SNI)")
	}
	return out, nil
}

// parseSingleCode parses exactly one scan code (replace-one flow).
func parseSingleCode(input string, res []scanResult) (string, error) {
	toks := pickTokens(input)
	if len(toks) == 1 && isCancelToken(toks[0]) {
		return "", errPickCancelled
	}
	if len(toks) != 1 {
		return "", errors.New("type exactly one code, e.g. 7 (q = cancel)")
	}
	code, err := strconv.Atoi(toks[0])
	if err != nil {
		return "", fmt.Errorf("%q is not a code (type one number from the list)", toks[0])
	}
	return codeHost(res, code)
}

// printScanResults shows the scan as a coded table, fastest working first.
func printScanResults(w io.Writer, res []scanResult, current []string, autoPick []string) {
	cur := map[string]bool{}
	for _, h := range current {
		cur[h] = true
	}
	pick := map[string]bool{}
	for _, h := range autoPick {
		pick[h] = true
	}
	working := 0
	for _, r := range res {
		if r.err == nil {
			working++
		}
	}
	fmt.Fprintf(w, "\n  Code  Ping/TLS  SNI\n")
	fmt.Fprintf(w, "  ----  --------  ----------------------------------------\n")
	for i, r := range res {
		marks := ""
		if cur[r.host] {
			marks += "  [current]"
		}
		if pick[r.host] {
			marks += "  [auto pick]"
		}
		if r.err == nil {
			fmt.Fprintf(w, "  %4d  %5d ms  %s%s\n", i+1, r.rtt.Milliseconds(), r.host, marks)
		} else {
			fmt.Fprintf(w, "  %4d      fail  %s%s\n", i+1, r.host, marks)
		}
	}
	fmt.Fprintf(w, "\n  %d of %d domains work from this server. Ping/TLS is the real TLS handshake time.\n", working, len(res))
}

func printCurrentSNIList(w io.Writer, current []string) {
	fmt.Fprintf(w, "\n  Current rotation list (in use order):\n")
	for i, h := range current {
		fmt.Fprintf(w, "  %4d  %s\n", i+1, h)
	}
}

// readPickLine reads one line; EOF with no text is a cancel, never a default.
func readPickLine(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if strings.TrimSpace(line) == "" && err != nil {
		fmt.Fprintln(w)
		return "", errPickCancelled
	}
	return strings.TrimSpace(line), nil
}

// confirmPick asks before saving. It returns "save", "cancel" or "again".
func confirmPick(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	for {
		line, err := readPickLine(r, w, prompt)
		if err != nil {
			return "", err
		}
		switch normalizePickInput(strings.TrimSpace(line)) {
		case "", "y", "yes":
			return "save", nil
		case "n", "no", "q", "quit", "cancel":
			return "cancel", nil
		case "r", "redo", "again":
			return "again", nil
		default:
			fmt.Fprintln(w, "  Type y to save, r to choose again, or n to cancel without changes.")
		}
	}
}

// promptCodeSelection runs the multi-code prompt until the operator confirms
// an exact list or cancels. autoN is what the word "auto" selects.
func promptCodeSelection(r *bufio.Reader, w io.Writer, res []scanResult, autoN int) ([]string, error) {
	ms := map[string]int64{}
	for _, x := range res {
		ms[x.host] = x.rtt.Milliseconds()
	}
	fmt.Fprintf(w, "\n  Type the codes you want, in the order they should be used.\n")
	fmt.Fprintf(w, "  Examples:  2 5 7     2,5,7     1-4 8\n")
	fmt.Fprintf(w, "  auto = best %d,  all = every working domain,  q = cancel (nothing changes)\n", autoN)
	for {
		line, err := readPickLine(r, w, "\n  Codes: ")
		if err != nil {
			return nil, err
		}
		list, err := parseCodeSelection(line, res, autoN)
		if errors.Is(err, errPickCancelled) {
			return nil, err
		}
		if err != nil {
			fmt.Fprintf(w, "  ! %v\n", err)
			continue
		}
		if len(list) < 2 {
			fmt.Fprintln(w, "  ! Choose at least two different SNIs for rotation.")
			continue
		}
		fmt.Fprintf(w, "\n  Your manual list (%d SNIs, in this order):\n", len(list))
		for i, h := range list {
			fmt.Fprintf(w, "  %4d  %5d ms  %s\n", i+1, ms[h], h)
		}
		act, err := confirmPick(r, w, "\n  Save this list? [Y/n/r=choose again]: ")
		if err != nil {
			return nil, err
		}
		switch act {
		case "save":
			return list, nil
		case "cancel":
			return nil, errPickCancelled
		}
	}
}

// promptCurrentSlot asks which entry of the current list to replace (1-based).
func promptCurrentSlot(r *bufio.Reader, w io.Writer, current []string) (int, error) {
	printCurrentSNIList(w, current)
	for {
		line, err := readPickLine(r, w, fmt.Sprintf("\n  Which current SNI do you want to replace? Type its number (1-%d, q=cancel): ", len(current)))
		if err != nil {
			return 0, err
		}
		toks := pickTokens(line)
		if len(toks) == 1 && isCancelToken(toks[0]) {
			return 0, errPickCancelled
		}
		if len(toks) != 1 {
			fmt.Fprintln(w, "  ! Type exactly one number from the current list.")
			continue
		}
		n, err := strconv.Atoi(toks[0])
		if err != nil || n < 1 || n > len(current) {
			fmt.Fprintf(w, "  ! Type a number between 1 and %d.\n", len(current))
			continue
		}
		return n - 1, nil
	}
}

// promptReplacementCode asks for the single scan code that replaces
// current[slot], rejecting duplicates already elsewhere in the list.
func promptReplacementCode(r *bufio.Reader, w io.Writer, res []scanResult, current []string, slot int) (string, error) {
	fmt.Fprintf(w, "\n  Replacing current #%d: %s\n", slot+1, current[slot])
	fmt.Fprintf(w, "  Type ONE code from the scan list above (q = cancel, nothing changes).\n")
	for {
		line, err := readPickLine(r, w, "\n  Replacement code: ")
		if err != nil {
			return "", err
		}
		host, err := parseSingleCode(line, res)
		if errors.Is(err, errPickCancelled) {
			return "", err
		}
		if err != nil {
			fmt.Fprintf(w, "  ! %v\n", err)
			continue
		}
		dup := false
		for i, h := range current {
			if h == host && i != slot {
				dup = true
			}
		}
		if dup {
			fmt.Fprintf(w, "  ! %s is already #%d in your list; choose a different code.\n", host, indexOf(current, host)+1)
			continue
		}
		if host == current[slot] {
			fmt.Fprintln(w, "  That is the same SNI already in this slot; nothing to change.")
			return "", errPickCancelled
		}
		fmt.Fprintf(w, "\n  Change #%d:  %s  ->  %s\n", slot+1, current[slot], host)
		fmt.Fprintln(w, "  The other SNIs and their order stay exactly as they are.")
		act, err := confirmPick(r, w, "\n  Save this change? [Y/n/r=choose another code]: ")
		if err != nil {
			return "", err
		}
		switch act {
		case "save":
			return host, nil
		case "cancel":
			return "", errPickCancelled
		}
	}
}

func indexOf(list []string, host string) int {
	for i, h := range list {
		if h == host {
			return i
		}
	}
	return -1
}
