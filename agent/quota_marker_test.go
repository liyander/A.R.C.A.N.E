package agent

import "testing"

func TestQuotaMessagesFromLabRuns(t *testing.T) {
	// Cloudflare Workers AI free tier: out for the day, fail over.
	cf := `openai: status 429: {"errors":[{"message":"AiError: AiError: you have used up your daily free allocation of 10,000 neurons, please upgrade to Cloudflare's Workers Paid plan if you would like to continue usage. (a3d8)","code":4006}],"success":false}`
	if !IsQuotaExhaustedMessage(cf) {
		t.Error("Cloudflare daily allocation not treated as exhausted")
	}
	// Google per-minute limit with its metric: stays on the provider.
	g := `status 429: {"error":{"code":429,"message":"Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 15, model: gemini-3.1-flash-lite. Please retry in 7s.","status":"RESOURCE_EXHAUSTED"}}`
	if IsQuotaExhaustedMessage(g) {
		t.Error("Google per-minute quota metric treated as exhausted")
	}
}

func TestQuotaDailyWithRetryHintStillExhausted(t *testing.T) {
	m := `status 429: {"error":{"message":"You exceeded your current quota. Please retry in 40s.","details":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier"}],"status":"RESOURCE_EXHAUSTED"}}`
	if !IsQuotaExhaustedMessage(m) {
		t.Error("daily quota with a retry hint not treated as exhausted")
	}
}
