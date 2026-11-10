package main

import (
	"errors"
	"fmt"
	"io"
	"time"
)

type registryConsent struct {
	Kind          string `json:"kind"`
	Version       string `json:"version"`
	PolicyVersion string `json:"policy_version"`
	GivenAt       string `json:"given_at"`
	Source        string `json:"source"`
	WithdrawnAt   string `json:"withdrawn_at,omitempty"`
}

func validConsentKind(kind string) bool { return kind == "pd" || kind == "ads" }

func validConsentText(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func (c registryConsent) validate() error {
	if !validConsentKind(c.Kind) {
		return errors.New("kind must be pd or ads")
	}
	if !validConsentText(c.Version) || !validConsentText(c.PolicyVersion) || !validConsentText(c.Source) {
		return errors.New("consent version, policy version and source must be 1..32 printable ASCII characters")
	}
	given, err := time.Parse(time.RFC3339, c.GivenAt)
	if err != nil {
		return errors.New("consent given_at must be RFC3339")
	}
	if c.WithdrawnAt != "" {
		withdrawn, err := time.Parse(time.RFC3339, c.WithdrawnAt)
		if err != nil || withdrawn.Before(given) {
			return errors.New("consent withdrawn_at must be RFC3339 and not before given_at")
		}
	}
	return nil
}

func consentTime(value string, now time.Time) (string, error) {
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return "", errors.New("consent time must be RFC3339")
	}
	if at.After(now.Add(5 * time.Minute)) {
		return "", errors.New("consent time is in the future (maximum clock tolerance is 5 minutes)")
	}
	return at.UTC().Format(time.RFC3339Nano), nil
}

// Consent retention is independent of token expiry and the nickname grace.
const consentRetention = 365 * 24 * time.Hour

func (r *keyRegistry) purgeConsents(now time.Time, dry bool, out io.Writer) int {
	removed := 0
	for n := range r.Keys {
		kept := make([]registryConsent, 0, len(r.Keys[n].Consents))
		for _, c := range r.Keys[n].Consents {
			at, err := time.Parse(time.RFC3339, c.WithdrawnAt)
			if err == nil && now.After(at.Add(consentRetention)) {
				removed++
				continue
			}
			kept = append(kept, c)
		}
		if !dry {
			r.Keys[n].Consents = kept
		}
	}
	verb := "deleted consents"
	if dry {
		verb = "would delete consents"
	}
	fmt.Fprintf(out, "%s: %d\n", verb, removed)
	return removed
}
