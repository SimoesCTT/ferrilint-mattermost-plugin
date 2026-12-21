package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type finding struct {
	Severity string // critical, high, medium, low
	Code     string
	Line     int // 1-based, 0 = whole file
	Message  string
}

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
var severityCost = map[string]int{"critical": 25, "high": 12, "medium": 5, "low": 2}

var (
	reField       = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$`)
	reSection     = regexp.MustCompile(`^%(prep|build|install|check|clean|files|changelog|description|pre|post|preun|postun|pretrans|posttrans|verifyscript|triggerin|triggerun)\b`)
	reAttr        = regexp.MustCompile(`%attr\(\s*([0-7]{3,4}|-)\s*,`)
	reInstallMode = regexp.MustCompile(`install\s+[^|;&]*-m\s*([0-7]{3,4})`)
	reChmodMode   = regexp.MustCompile(`chmod\s+(?:-R\s+)?([0-7]{3,4})\b`)
)

// auditSpec runs the spec-text rule set. It is a focused subset of ferrilint:
// it never executes anything from the spec.
func auditSpec(spec string) []finding {
	var out []finding
	add := func(sev, code string, line int, msg string) {
		out = append(out, finding{sev, code, line, msg})
	}
	lines := strings.Split(spec, "\n")
	fields := map[string]string{}
	sections := map[string]int{}
	section := ""
	hardening := false
	for i, raw := range lines {
		ln := i + 1
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if m := reSection.FindStringSubmatch(line); m != nil {
			section = m[1]
			sections[section] = ln
			continue
		}
		if section == "" {
			if m := reField.FindStringSubmatch(line); m != nil {
				fields[strings.ToLower(m[1])] = strings.TrimSpace(m[2])
				if strings.HasPrefix(strings.ToLower(m[1]), "source") {
					v := strings.TrimSpace(m[2])
					if strings.HasPrefix(v, "http://") {
						add("high", "FL001", ln, "Source fetched over plain HTTP; use HTTPS so the tarball cannot be swapped in transit.")
					}
					if !strings.Contains(v, "://") && !strings.HasPrefix(v, "%{") {
						add("low", "FL002", ln, "Source has no URL; reviewers cannot verify provenance.")
					}
				}
				continue
			}
		}
		// Hardening signals anywhere in the spec.
		if strings.Contains(lower, "_hardened_build") || strings.Contains(lower, "-fstack-protector") ||
			strings.Contains(lower, "_fortify_source") || strings.Contains(lower, "-wl,-z,relro") ||
			strings.Contains(lower, "%set_build_flags") || strings.Contains(lower, "%{build_cflags}") {
			hardening = true
		}
		// Network access during build.
		if section == "prep" || section == "build" || section == "install" {
			if regexp.MustCompile(`\b(curl|wget)\b`).MatchString(lower) || strings.Contains(lower, "git clone") {
				add("high", "FL010", ln, "Network fetch during build; builds must be hermetic and use declared Sources.")
			}
		}
		// Dangerous scriptlet / install commands.
		if regexp.MustCompile(`(curl|wget)[^|]*\|\s*(sh|bash)\b`).MatchString(lower) {
			add("critical", "FL020", ln, "Pipes downloaded code into a shell; never do this.")
		}
		scriptlet := map[string]bool{"pre": true, "post": true, "preun": true, "postun": true,
			"pretrans": true, "posttrans": true, "verifyscript": true, "install": true}[section]
		if scriptlet {
			switch {
			case strings.Contains(lower, "setenforce 0"):
				add("critical", "FL021", ln, "Disables SELinux enforcement from a package scriptlet.")
			case regexp.MustCompile(`\brm\s+-rf\s+(/|\$\{?buildroot\}?/\s*$|/\*)`).MatchString(lower) && !strings.Contains(lower, "%{buildroot}"):
				add("critical", "FL022", ln, "Recursive force-delete of an absolute path in a scriptlet.")
			case strings.Contains(lower, "chmod 777") || strings.Contains(lower, "chmod -r 777"):
				add("high", "FL023", ln, "chmod 777 makes files world-writable; set exact modes instead.")
			case strings.Contains(lower, "chmod +s") || strings.Contains(lower, "chmod u+s"):
				add("high", "FL024", ln, "Sets the setuid bit; justify it or drop it.")
			case regexp.MustCompile(`\buseradd\b`).MatchString(lower) && !strings.Contains(lower, "-r") && !strings.Contains(lower, "--system"):
				add("medium", "FL025", ln, "useradd without --system creates a regular login-capable account; use sysusers.d or useradd -r.")
			case strings.Contains(lower, "systemctl enable") && section != "post":
				add("low", "FL026", ln, "systemctl enable outside %post; prefer %systemd_post macros.")
			case strings.Contains(lower, "eval "):
				add("medium", "FL027", ln, "eval in a scriptlet makes behaviour hard to audit.")
			}
		}
		// File modes in %files / %install.
		for _, re := range []*regexp.Regexp{reAttr, reInstallMode, reChmodMode} {
			if re == reChmodMode && strings.Contains(lower, "chmod 777") {
				continue // already reported as FL023
			}
			if m := re.FindStringSubmatch(line); m != nil {
				mode, err := strconv.ParseInt(m[1], 8, 32)
				if err == nil {
					if mode&0o002 != 0 {
						add("high", "FL030", ln, fmt.Sprintf("Mode %s is world-writable.", m[1]))
					}
					if mode&0o4000 != 0 || mode&0o2000 != 0 {
						add("high", "FL031", ln, fmt.Sprintf("Mode %s sets setuid/setgid.", m[1]))
					}
				}
			}
		}
		if section == "files" && (strings.Contains(line, "/etc/cron") || strings.Contains(line, "cron.d/")) {
			add("medium", "FL032", ln, "Installs a cron entry; confirm the schedule and user are intended.")
		}
	}
	// Whole-file checks.
	for _, req := range []struct{ field, sev string }{
		{"name", "high"}, {"version", "high"}, {"summary", "medium"}, {"license", "high"},
	} {
		if fields[req.field] == "" {
			add(req.sev, "FL040", 0, "Missing "+req.field+" field.")
		}
	}
	if v := fields["name"]; strings.Contains(v, "%{") {
		add("low", "FL041", 0, "Name is macro-valued ("+v+"); literal identity fields audit more cleanly.")
	}
	if v := fields["version"]; strings.Contains(v, "%{") {
		add("low", "FL042", 0, "Version is macro-valued ("+v+"); literal identity fields audit more cleanly.")
	}
	if lic := strings.ToLower(fields["license"]); lic != "" &&
		!regexp.MustCompile(`(mit|apache|gpl|lgpl|bsd|mpl|isc|zlib|cc0|unlicense|epl|artistic|python|boost|openssl|public domain|source-available|proprietary)`).MatchString(lic) {
		add("medium", "FL043", 0, "License value \""+fields["license"]+"\" is not a recognised SPDX-style identifier.")
	}
	if _, ok := sections["check"]; !ok {
		add("low", "FL050", 0, "No %check section; upstream tests never run at build time.")
	}
	if _, ok := sections["changelog"]; !ok {
		add("low", "FL051", 0, "No %changelog section.")
	}
	if _, ok := sections["description"]; !ok {
		add("low", "FL052", 0, "No %description section.")
	}
	if !hardening {
		add("medium", "FL060", 0, "No compiler-hardening signals found (_hardened_build, stack-protector, FORTIFY, RELRO, %set_build_flags).")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if severityRank[out[i].Severity] != severityRank[out[j].Severity] {
			return severityRank[out[i].Severity] < severityRank[out[j].Severity]
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func specScore(findings []finding) int {
	score := 100
	for _, f := range findings {
		score -= severityCost[f.Severity]
	}
	if score < 0 {
		score = 0
	}
	return score
}

func formatSpecReport(findings []finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#### ferrilint spec audit — hygiene score %d/100\n", specScore(findings))
	if len(findings) == 0 {
		b.WriteString("No findings. Clean spec text by this rule set.\n")
	}
	icons := map[string]string{"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}
	for _, f := range findings {
		where := "file"
		if f.Line > 0 {
			where = fmt.Sprintf("line %d", f.Line)
		}
		fmt.Fprintf(&b, "- %s **%s** `%s` (%s): %s\n", icons[f.Severity], f.Severity, f.Code, where, f.Message)
	}
	b.WriteString("\n_Spec-text subset of ferrilint; built RPM/ELF artifact auditing is the full product._")
	return b.String()
}
