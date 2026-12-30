package httpserver

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

func jsonMarshal(value any) (string, error) {
	raw, err := json.Marshal(value)
	return string(raw), err
}

func jsonUnmarshal(raw string, target any) error {
	return json.Unmarshal([]byte(raw), target)
}

func bindJSON(c *gin.Context, target any) bool {
	decoder := json.NewDecoder(c.Request.Body)
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "invalid_request", "message": "invalid request body"})
		return false
	}
	return true
}

func fail(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"code": code, "message": message})
}

func pageParams(c *gin.Context) (page, pageSize, offset int) {
	page = 1
	pageSize = 20
	if parsed, err := strconv.Atoi(c.Query("page")); err == nil && parsed > 0 {
		page = parsed
	}
	if parsed, err := strconv.Atoi(c.Query("pageSize")); err == nil && parsed > 0 {
		pageSize = parsed
		if pageSize > 100 {
			pageSize = 100
		}
	}
	return page, pageSize, (page - 1) * pageSize
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func queryLike(c *gin.Context) string {
	value := strings.TrimSpace(c.Query("keyword"))
	if value == "" {
		value = strings.TrimSpace(c.Query("q"))
	}
	return "%" + value + "%"
}
