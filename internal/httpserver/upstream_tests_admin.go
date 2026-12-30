package httpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/xufengnian587-stack/AI-Gateway/internal/gateway"
)

func (s *Server) testUpstreamModel(c *gin.Context, accountID int64) {
	var payload struct {
		RequestModelName string         `json:"requestModelName"`
		Protocol         string         `json:"protocol"`
		ModelID          int64          `json:"modelId"`
		KeyID            int64          `json:"keyId"`
		Rerank           map[string]any `json:"rerank"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if payload.ModelID <= 0 && strings.TrimSpace(payload.RequestModelName) == "" {
		fail(c, http.StatusBadRequest, "invalid_model", "requestModelName or modelId is required")
		return
	}
	var requestBody map[string]any
	switch strings.ToLower(payload.Protocol) {
	case "rerank":
		requestBody = payload.Rerank
		if requestBody == nil {
			requestBody = map[string]any{"query": "ping", "documents": []string{"ping"}}
		}
	case "openai_responses", "openairesponses":
		requestBody = map[string]any{"input": "Reply with OK.", "max_output_tokens": 8}
	case "anthropic_messages", "anthropicmessages":
		requestBody = map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Reply with OK."}}, "max_tokens": 8}
	case "openai_embeddings", "openaiembeddings":
		requestBody = map[string]any{"input": "health check"}
	default:
		requestBody = map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Reply with OK."}}, "max_tokens": 8}
	}
	started := time.Now()
	result, err := s.gateway.TestUpstream(c.Request.Context(), gateway.UpstreamTestRequest{
		AccountID: accountID, ModelID: payload.ModelID, KeyID: payload.KeyID,
		RequestModelName: payload.RequestModelName, Protocol: payload.Protocol, Payload: requestBody,
	})
	if err != nil {
		code := "upstream_test_failed"
		if result != nil {
			code = "upstream_error"
		}
		fail(c, http.StatusBadGateway, code, err.Error())
		return
	}
	response := gin.H{"requestModelName": payload.RequestModelName, "upstreamModelName": result.UpstreamModel,
		"durationMs": time.Since(started).Milliseconds()}
	if strings.EqualFold(payload.Protocol, "rerank") {
		response["rerankResults"] = rerankTestResults(result.Body)
	}
	c.JSON(http.StatusOK, response)
}

func rerankTestResults(raw []byte) []gin.H {
	var payload struct {
		Results []struct {
			Index          int     `json:"index"`
			RelevanceScore float64 `json:"relevance_score"`
			Document       struct {
				Text  string `json:"text"`
				Image string `json:"image"`
				Video string `json:"video"`
			} `json:"document"`
		} `json:"results"`
	}
	_ = json.Unmarshal(raw, &payload)
	results := make([]gin.H, 0, len(payload.Results))
	for _, item := range payload.Results {
		document := gin.H{}
		if item.Document.Text != "" {
			document["text"] = item.Document.Text
		}
		if item.Document.Image != "" {
			document["image"] = item.Document.Image
		}
		if item.Document.Video != "" {
			document["video"] = item.Document.Video
		}
		results = append(results, gin.H{"index": item.Index, "relevanceScore": item.RelevanceScore, "document": document})
	}
	return results
}

func (s *Server) testUpstreamSpeech(c *gin.Context, accountID int64) {
	var payload struct {
		RequestModelName string `json:"requestModelName"`
		Protocol         string `json:"protocol"`
		Input            string `json:"input"`
		Voice            string `json:"voice"`
		ResponseFormat   string `json:"responseFormat"`
		ModelID          int64  `json:"modelId"`
		KeyID            int64  `json:"keyId"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	if strings.TrimSpace(payload.Input) == "" {
		fail(c, http.StatusBadRequest, "invalid_input", "input is required")
		return
	}
	if payload.ResponseFormat == "" {
		payload.ResponseFormat = "mp3"
	}
	if payload.Voice == "" {
		payload.Voice = "alloy"
	}
	result, err := s.gateway.TestUpstream(c.Request.Context(), gateway.UpstreamTestRequest{
		AccountID: accountID, ModelID: payload.ModelID, KeyID: payload.KeyID,
		RequestModelName: payload.RequestModelName, Protocol: payload.Protocol,
		Payload: map[string]any{"input": payload.Input, "voice": payload.Voice, "response_format": payload.ResponseFormat},
	})
	if err != nil {
		fail(c, http.StatusBadGateway, "speech_test_failed", err.Error())
		return
	}
	contentType := result.ContentType
	if contentType == "" {
		contentType = "audio/mpeg"
	}
	c.Data(http.StatusOK, contentType, result.Body)
}

func (s *Server) testUpstreamTranscription(c *gin.Context, accountID int64) {
	if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
		fail(c, http.StatusBadRequest, "invalid_multipart", err.Error())
		return
	}
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		fail(c, http.StatusBadRequest, "file_required", "audio file is required")
		return
	}
	defer file.Close()
	fileBytes, err := io.ReadAll(io.LimitReader(file, 32<<20))
	if err != nil {
		fail(c, http.StatusBadRequest, "file_read_failed", err.Error())
		return
	}
	modelID, _ := strconv.ParseInt(c.PostForm("modelId"), 10, 64)
	keyID, _ := strconv.ParseInt(c.PostForm("keyId"), 10, 64)
	requestModelName := c.PostForm("requestModelName")
	var upstreamModel string
	if modelID > 0 {
		_ = s.store.QueryRow("SELECT upstream_model_name FROM upstream_account_models WHERE id = ? AND account_id = ?", modelID, accountID).Scan(&upstreamModel)
	} else {
		_ = s.store.QueryRow(`SELECT upstream_model_name FROM upstream_account_models
			WHERE account_id = ? AND request_model_name = ? ORDER BY sort, id LIMIT 1`, accountID, requestModelName).Scan(&upstreamModel)
	}
	if upstreamModel == "" {
		fail(c, http.StatusNotFound, "model_not_found", "transcription model not found")
		return
	}
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	_ = writer.WriteField("model", upstreamModel)
	for _, field := range []string{"language", "prompt", "response_format", "temperature"} {
		if value := c.PostForm(field); value != "" {
			_ = writer.WriteField(field, value)
		}
	}
	part, _ := writer.CreateFormFile("file", header.Filename)
	_, _ = part.Write(fileBytes)
	_ = writer.Close()
	result, err := s.gateway.TestUpstream(c.Request.Context(), gateway.UpstreamTestRequest{
		AccountID: accountID, ModelID: modelID, KeyID: keyID, RequestModelName: requestModelName,
		Protocol: "openaiTranscriptions", RawBody: buffer.Bytes(), ContentType: writer.FormDataContentType(),
	})
	if err != nil {
		fail(c, http.StatusBadGateway, "transcription_test_failed", err.Error())
		return
	}
	var parsed struct {
		Text string `json:"text"`
	}
	text := strings.TrimSpace(string(result.Body))
	if json.Unmarshal(result.Body, &parsed) == nil {
		text = parsed.Text
	}
	c.JSON(http.StatusOK, gin.H{"transcription": gin.H{"text": text}})
}
