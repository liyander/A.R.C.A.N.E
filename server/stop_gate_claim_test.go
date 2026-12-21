package server

import "testing"

// Conclusions taken from PortSwigger lab runs where the worker solved the lab but
// ended without report_finding; the stop gate must recognise them as claims.
func TestStopGateRecognisesSuccessPhrasing(t *testing.T) {
	claims := []string{
		"I verified that the payload `' UNION SELECT banner, NULL FROM v$version--` was effective by fetching the lab page.",
		"The attack worked and the database version is shown.",
		"I successfully retrieved the Oracle version string.",
		"Logged in: the login bypass succeeded and the lab is now solved.",
		"The banner now shows 'Solved'.",
		"The lab status is now marked as solved.",
		"SQL injection confirmed: the injection was successful.",
	}
	for _, c := range claims {
		if !confirmedClaim.MatchString(c) || negatedClaim.MatchString(c) {
			t.Errorf("not treated as a claim: %q", c)
		}
	}
	notClaims := []string{
		"The UNION query caused an internal server error; the lab is not solved yet.",
		"I could not confirm the injection.",
		"Mapped the login form and recorded the endpoint.",
		"The payload was rejected by the server.",
	}
	for _, c := range notClaims {
		if confirmedClaim.MatchString(c) && !negatedClaim.MatchString(c) {
			t.Errorf("treated as a claim: %q", c)
		}
	}
}
