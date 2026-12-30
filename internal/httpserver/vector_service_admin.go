package httpserver

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

func (s *Server) testVectorService(c *gin.Context) {
	if !s.gateway.VectorServiceConfigured() {
		fail(c, http.StatusConflict, "vector_service_unconfigured", "vector service is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), s.gateway.EmbeddingTimeout())
	defer cancel()
	started := time.Now()
	vectors, err := s.gateway.Embed(ctx, []string{"vector service health check"})
	if err != nil {
		fail(c, http.StatusBadGateway, "vector_service_test_failed", err.Error())
		return
	}
	if len(vectors) == 0 || len(vectors[0]) == 0 {
		fail(c, http.StatusBadGateway, "invalid_vector_response", "embedding service returned an empty vector")
		return
	}
	c.JSON(http.StatusOK, gin.H{"dimension": len(vectors[0]), "durationMs": time.Since(started).Milliseconds()})
}
