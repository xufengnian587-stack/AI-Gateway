package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

func anthropicRequest(input map[string]any) map[string]any {
	messages := make([]any, 0)
	systemParts := make([]string, 0)
	if raw, ok := input["messages"].([]any); ok {
		for _, value := range raw {
			message, ok := value.(map[string]any)
			if !ok {
				continue
			}
			role, _ := message["role"].(string)
			text := contentText(message["content"])
			if role == "system" {
				if text != "" {
					systemParts = append(systemParts, text)
				}
				continue
			}
			if role == "developer" {
				role = "system"
			}
			if role != "assistant" {
				role = "user"
			}
			messages = append(messages, map[string]any{"role": role, "content": text})
		}
	}
	maxTokens := intValueDefault(input["max_output_tokens"], intValueDefault(input["max_tokens"], 1024))
	result := map[string]any{
		"model": input["model"], "messages": messages, "max_tokens": maxTokens,
	}
	if len(systemParts) > 0 {
		result["system"] = strings.Join(systemParts, "\n\n")
	}
	for _, key := range []string{"stream", "temperature", "top_p"} {
		if value, ok := input[key]; ok {
			result[key] = value
		}
	}
	if stop, ok := input["stop"]; ok {
		result["stop_sequences"] = stop
	}
	return result
}

func openAIRequest(input map[string]any) map[string]any {
	messages := make([]any, 0)
	if system, ok := input["system"].(string); ok && system != "" {
		messages = append(messages, map[string]any{"role": "system", "content": system})
	}
	if raw, ok := input["messages"].([]any); ok {
		for _, value := range raw {
			message, ok := value.(map[string]any)
			if !ok {
				continue
			}
			messages = append(messages, map[string]any{
				"role": message["role"], "content": contentText(message["content"]),
			})
		}
	}
	result := map[string]any{"model": input["model"], "messages": messages}
	if value, ok := input["max_tokens"]; ok {
		result["max_tokens"] = value
	}
	for _, key := range []string{"stream", "temperature", "top_p", "stop"} {
		if value, ok := input[key]; ok {
			result[key] = value
		}
	}
	return result
}

func geminiRequest(input map[string]any) map[string]any {
	contents := make([]any, 0)
	systemParts := make([]string, 0)
	if raw, ok := input["messages"].([]any); ok {
		for _, value := range raw {
			message, ok := value.(map[string]any)
			if !ok {
				continue
			}
			role, _ := message["role"].(string)
			text := contentText(message["content"])
			if role == "system" || role == "developer" {
				systemParts = append(systemParts, text)
				continue
			}
			geminiRole := "user"
			if role == "assistant" {
				geminiRole = "model"
			}
			contents = append(contents, map[string]any{
				"role": geminiRole, "parts": []any{map[string]any{"text": text}},
			})
		}
	}
	result := map[string]any{"contents": contents}
	if len(systemParts) > 0 {
		result["systemInstruction"] = map[string]any{"parts": []any{map[string]any{"text": strings.Join(systemParts, "\n\n")}}}
	}
	generation := map[string]any{}
	if value, ok := input["temperature"]; ok {
		generation["temperature"] = value
	}
	if value, ok := input["max_tokens"]; ok {
		generation["maxOutputTokens"] = value
	}
	if len(generation) > 0 {
		result["generationConfig"] = generation
	}
	return result
}

func contentText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		parts := make([]string, 0)
		for _, item := range typed {
			if object, ok := item.(map[string]any); ok {
				if text, ok := object["text"].(string); ok {
					parts = append(parts, text)
				}
				if text, ok := object["content"].(string); ok {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if text, ok := typed["text"].(string); ok {
			return text
		}
		if text, ok := typed["content"].(string); ok {
			return text
		}
	}
	return ""
}

func (s *Service) convertResponse(c *gin.Context, route, provider string, stream bool, response *http.Response) (bytes.Buffer, error) {
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return *bytes.NewBuffer(data), err
	}
	result := data
	switch {
	case strings.EqualFold(provider, "anthropic") && route == "/v1/chat/completions":
		if stream {
			result = anthropicSSEToOpenAI(data)
		} else {
			result = anthropicJSONToOpenAI(data)
		}
	case !strings.EqualFold(provider, "anthropic") && route == "/v1/messages":
		if stream {
			result = openAISSEToAnthropic(data)
		} else {
			result = openAIToAnthropic(data)
		}
	case (strings.EqualFold(provider, "gemini") || strings.EqualFold(provider, "google")) && !stream:
		result = geminiToOpenAI(data)
	}
	if _, err := c.Writer.Write(result); err != nil {
		return *bytes.NewBuffer(result), err
	}
	c.Writer.Flush()
	return *bytes.NewBuffer(result), nil
}

func anthropicJSONToOpenAI(data []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	text := contentText(doc["content"])
	stopReason := fmt.Sprint(doc["stop_reason"])
	finish := "stop"
	if stopReason == "max_tokens" {
		finish = "length"
	}
	model := doc["model"]
	usageObject, _ := doc["usage"].(map[string]any)
	usage := map[string]any{
		"prompt_tokens":     intValueDefault(usageObject["input_tokens"], 0),
		"completion_tokens": intValueDefault(usageObject["output_tokens"], 0),
		"total_tokens":      intValueDefault(usageObject["input_tokens"], 0) + intValueDefault(usageObject["output_tokens"], 0),
	}
	result := map[string]any{
		"id": doc["id"], "object": "chat.completion", "created": 0, "model": model,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": finish}},
		"usage":   usage,
	}
	raw, _ := json.Marshal(result)
	return raw
}

func openAIToAnthropic(data []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	text := ""
	choices, _ := doc["choices"].([]any)
	if len(choices) > 0 {
		if choice, ok := choices[0].(map[string]any); ok {
			if message, ok := choice["message"].(map[string]any); ok {
				text = contentText(message["content"])
			}
		}
	}
	usageObject, _ := doc["usage"].(map[string]any)
	result := map[string]any{
		"id": doc["id"], "type": "message", "role": "assistant", "model": doc["model"],
		"content":     []any{map[string]any{"type": "text", "text": text}},
		"stop_reason": "end_turn",
		"usage":       map[string]any{"input_tokens": intValueDefault(usageObject["prompt_tokens"], 0), "output_tokens": intValueDefault(usageObject["completion_tokens"], 0)},
	}
	raw, _ := json.Marshal(result)
	return raw
}

func geminiToOpenAI(data []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	candidates, _ := doc["candidates"].([]any)
	text := ""
	if len(candidates) > 0 {
		if candidate, ok := candidates[0].(map[string]any); ok {
			if content, ok := candidate["content"].(map[string]any); ok {
				text = contentText(content["parts"])
			}
		}
	}
	usageObject, _ := doc["usageMetadata"].(map[string]any)
	result := map[string]any{
		"id": "chatcmpl-gemini", "object": "chat.completion", "model": "",
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
		"usage": map[string]any{
			"prompt_tokens":     intValueDefault(usageObject["promptTokenCount"], 0),
			"completion_tokens": intValueDefault(usageObject["candidatesTokenCount"], 0),
			"total_tokens":      intValueDefault(usageObject["totalTokenCount"], 0),
		},
	}
	raw, _ := json.Marshal(result)
	return raw
}

func anthropicSSEToOpenAI(data []byte) []byte {
	var output bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(raw), &event) != nil {
			continue
		}
		switch fmt.Sprint(event["type"]) {
		case "content_block_delta":
			delta, _ := event["delta"].(map[string]any)
			if text, ok := delta["text"].(string); ok {
				chunk := map[string]any{"object": "chat.completion.chunk", "model": event["model"], "choices": []any{map[string]any{
					"index": intValueDefault(event["index"], 0), "delta": map[string]any{"content": text}, "finish_reason": nil,
				}}}
				rawChunk, _ := json.Marshal(chunk)
				fmt.Fprintf(&output, "data: %s\n\n", rawChunk)
			}
		case "message_delta":
			usageObject, _ := event["usage"].(map[string]any)
			chunk := map[string]any{"object": "chat.completion.chunk", "choices": []any{map[string]any{
				"index": 0, "delta": map[string]any{}, "finish_reason": "stop",
			}}, "usage": map[string]any{
				"completion_tokens": intValueDefault(usageObject["output_tokens"], 0),
			}}
			rawChunk, _ := json.Marshal(chunk)
			fmt.Fprintf(&output, "data: %s\n\n", rawChunk)
		case "message_stop":
			output.WriteString("data: [DONE]\n\n")
		}
	}
	return output.Bytes()
}

func openAISSEToAnthropic(data []byte) []byte {
	var output bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" || raw == "[DONE]" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(raw), &event) != nil {
			continue
		}
		choices, _ := event["choices"].([]any)
		if len(choices) == 0 {
			continue
		}
		choice, _ := choices[0].(map[string]any)
		delta, _ := choice["delta"].(map[string]any)
		if text, ok := delta["content"].(string); ok {
			payload, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": text}})
			fmt.Fprintf(&output, "event: content_block_delta\ndata: %s\n\n", payload)
		}
	}
	payload, _ := json.Marshal(map[string]any{"type": "message_stop"})
	fmt.Fprintf(&output, "event: message_stop\ndata: %s\n\n", payload)
	return output.Bytes()
}
