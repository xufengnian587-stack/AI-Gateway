package gateway

import (
	"encoding/json"
	"testing"
)

func TestAnthropicRequestConversion(t *testing.T) {
	input := map[string]any{
		"model":      "upstream-model",
		"max_tokens": float64(128),
		"messages": []any{
			map[string]any{"role": "system", "content": "be concise"},
			map[string]any{"role": "user", "content": "hello"},
		},
	}
	converted := anthropicRequest(input)
	if converted["system"] != "be concise" {
		t.Fatalf("system = %#v", converted["system"])
	}
	if converted["max_tokens"] != 128 {
		t.Fatalf("max_tokens = %#v", converted["max_tokens"])
	}
}

func TestSSEUsageExtractionUsesLastUsageEvent(t *testing.T) {
	payload := []byte("data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4,\"total_tokens\":13}}\n\n" +
		"data: [DONE]\n\n")
	usage := extractUsage(payload)
	if usage.Input != 9 || usage.Output != 4 || usage.Total != 13 {
		t.Fatalf("usage = %+v", usage)
	}
}

func TestAnthropicResponseConversion(t *testing.T) {
	original := []byte(`{"id":"msg_1","model":"claude","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2}}`)
	converted := anthropicJSONToOpenAI(original)
	var document map[string]any
	if err := json.Unmarshal(converted, &document); err != nil {
		t.Fatal(err)
	}
	choices := document["choices"].([]any)
	message := choices[0].(map[string]any)["message"].(map[string]any)
	if message["content"] != "hello" {
		t.Fatalf("content = %#v", message["content"])
	}
}
