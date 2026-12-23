package llm

import "strings"

// Prompt caching for the Anthropic format.
//
// The API caches a prefix of the request in the order tools, system, messages.
// A breakpoint (cache_control on a block) writes an entry for everything up to
// that block and also looks for the longest entry an earlier request wrote.
// Every byte before a breakpoint has to repeat exactly. A write costs a bit more
// than plain input (1.25x), a read a tenth of it or less. Prefixes below the
// model's minimum length are not cached and cost nothing extra, so short
// requests need no special case.

// maxCacheBreakpoints is the API's limit per request.
const maxCacheBreakpoints = 4

// ephemeral is the default 5-minute lifetime. Every read renews it, and the
// steps of an agent run are seconds apart, so the 1-hour lifetime (written at
// 2x) would only cost more.
func ephemeral() map[string]any { return map[string]any{"type": "ephemeral"} }

// anthropicBlock is a content block on the wire: the neutral block plus the
// cache marker, which is no business of the neutral model.
type anthropicBlock struct {
	ContentBlock
	CacheControl map[string]any `json:"cache_control,omitempty"`
}

type anthropicMessage struct {
	Role    Role             `json:"role"`
	Content []anthropicBlock `json:"content"`
}

func toAnthropicMessages(msgs []Message) []anthropicMessage {
	out := make([]anthropicMessage, len(msgs))
	for i, m := range msgs {
		out[i] = anthropicMessage{Role: m.Role, Content: make([]anthropicBlock, len(m.Content))}
		for j, b := range m.Content {
			out[i].Content[j].ContentBlock = b
		}
	}
	return out
}

// markCacheBreakpoints places the breakpoints:
//
//   - the end of the conversation, which the next step reads;
//   - the end of the previous request, where the last step wrote its entry. The
//     API only looks back 20 blocks from a breakpoint, so a step with many
//     parallel tool calls could otherwise miss that entry;
//   - the end of the part that stays put while old tool results are being
//     cleared (stableBlocks, 0 = none);
//   - the static system prompt, which includes the tools before it;
//   - the last tool, if there is one left: agents of one kind share their tools
//     but not their system prompt.
//
// The first three only apply to a growing conversation, the first two only if its
// end is not about to be rewritten (tailVolatile).
func markCacheBreakpoints(body *anthropicReq, conversation bool, stableBlocks int, tailVolatile bool) {
	left := maxCacheBreakpoints
	if conversation {
		var blocks []*anthropicBlock
		prevEnd := 0
		for i := range body.Messages {
			if body.Messages[i].Role == RoleAssistant {
				prevEnd = len(blocks)
			}
			for j := range body.Messages[i].Content {
				blocks = append(blocks, &body.Messages[i].Content[j])
			}
		}
		if stableBlocks > len(blocks) {
			stableBlocks = 0
		}
		ends := []int{len(blocks), prevEnd, stableBlocks}
		if tailVolatile {
			ends = ends[2:]
		}
		for _, end := range ends {
			if markLastCacheable(blocks[:end]) {
				left--
			}
		}
	}
	if len(body.System) > 0 && body.System[0].Text != "" {
		body.System[0].CacheControl = ephemeral()
		left--
	}
	if n := len(body.Tools); n > 0 && left > 0 {
		body.Tools[n-1].CacheControl = ephemeral()
	}
}

// markLastCacheable marks the last block that may carry a marker (thinking and
// empty text blocks may not) and reports whether it set a new one.
func markLastCacheable(blocks []*anthropicBlock) bool {
	for i := len(blocks) - 1; i >= 0; i-- {
		b := blocks[i]
		if b.Type == BlockThinking || (b.Type == BlockText && strings.TrimSpace(b.Text) == "") {
			continue
		}
		if b.CacheControl != nil {
			return false
		}
		b.CacheControl = ephemeral()
		return true
	}
	return false
}
