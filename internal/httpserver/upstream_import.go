package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"github.com/gin-gonic/gin"
)

func (s *Server) importUpstreams(c *gin.Context) {
	var payload struct {
		Accounts []map[string]any `json:"accounts"`
		Models   []any            `json:"models"`
	}
	if !bindJSON(c, &payload) {
		return
	}
	created := make([]any, 0, len(payload.Accounts))
	for _, account := range payload.Accounts {
		raw, _ := json.Marshal(account)
		recorder := httptest.NewRecorder()
		importContext, _ := gin.CreateTestContext(recorder)
		importContext.Request = httptest.NewRequest(http.MethodPost, "/api/v1/admin/upstream-accounts", bytes.NewReader(raw))
		importContext.Request.Header.Set("Content-Type", "application/json")
		s.createUpstream(importContext)
		var response map[string]any
		if json.Unmarshal(recorder.Body.Bytes(), &response) == nil && recorder.Code >= 200 && recorder.Code < 300 {
			created = append(created, response)
		} else if response != nil {
			created = append(created, gin.H{"error": response})
		}
	}
	models := payload.Models
	if models == nil {
		models = []any{}
	}
	c.JSON(http.StatusOK, gin.H{"accounts": created, "models": models})
}
