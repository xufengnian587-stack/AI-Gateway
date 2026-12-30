package httpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func taskPublicID(id int64) string {
	return fmt.Sprintf("%032x", id)
}

func parseTaskPublicID(value string) (int64, bool) {
	parsed, err := strconv.ParseUint(value, 16, 64)
	return int64(parsed), err == nil && parsed > 0
}

func (s *Server) vectorTasks(c *gin.Context, kind string) {
	table, textColumn := vectorTaskSource(kind)
	if c.Request.Method == http.MethodPost {
		var payload struct {
			SampleIDs []int64 `json:"sampleIDs"`
			Limit     int     `json:"limit"`
		}
		_ = bindJSON(c, &payload)
		items, err := s.vectorTaskSamples(table, textColumn, payload.SampleIDs, payload.Limit, strings.HasSuffix(c.FullPath(), "/pending"))
		if err != nil {
			fail(c, http.StatusInternalServerError, "vector_task_query_failed", err.Error())
			return
		}
		if len(items) == 0 {
			code, message := "vector_task_samples_empty", "no samples require vector generation"
			if kind == "content_compliance" {
				code, message = "content_compliance_samples_empty", "no review samples; add review samples before building vectors"
			} else {
				code, message = "smart_routing_samples_empty", "no smart routing samples require vector generation"
			}
			fail(c, http.StatusConflict, code, message)
			return
		}
		if !s.gateway.VectorServiceConfigured() {
			fail(c, http.StatusConflict, "vector_service_unconfigured", "configure the vector service in settings first")
			return
		}
		taskID, taskErr := s.createVectorTask(kind, len(items))
		if taskErr != nil {
			fail(c, http.StatusInternalServerError, "vector_task_create_failed", taskErr.Error())
			return
		}
		s.runVectorTask(taskID, kind, items)
		view, _ := s.vectorTaskView(taskID, kind)
		c.JSON(http.StatusAccepted, view)
		return
	}
	rows, _ := s.store.Query("SELECT id FROM task_records WHERE type = ? ORDER BY id DESC LIMIT 20", vectorTaskType(kind))
	items := make([]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				if view, err := s.vectorTaskView(id, kind); err == nil {
					items = append(items, view)
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "current": s.latestRunningVectorTask(kind)})
}

func vectorTaskSource(kind string) (table, column string) {
	if kind == "content_compliance" {
		return "content_semantic_samples", "text_ciphertext"
	}
	return "smart_route_samples", "text_ciphertext"
}

func vectorTaskType(kind string) string {
	if kind == "content_compliance" {
		return "content_compliance_vector"
	}
	return "smart_routing_vector"
}

type vectorTaskSample struct {
	ID   int64
	Text string
}

func (s *Server) vectorTaskSamples(table, textColumn string, ids []int64, limit int, pendingOnly bool) ([]vectorTaskSample, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	query := "SELECT id, " + textColumn + " FROM " + table + " WHERE "
	args := []any{}
	if table == "smart_route_samples" {
		query += "deleted_at IS NULL AND "
	}
	if len(ids) > 0 {
		placeholders := make([]string, len(ids))
		for index, id := range ids {
			placeholders[index] = "?"
			args = append(args, id)
		}
		query += "id IN (" + strings.Join(placeholders, ",") + ")"
	} else {
		query += "vector_dim = 0"
		if pendingOnly {
			query += " AND enabled = 1"
		}
	}
	query += " ORDER BY id LIMIT ?"
	args = append(args, limit)
	rows, err := s.store.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]vectorTaskSample, 0)
	for rows.Next() {
		var item vectorTaskSample
		if rows.Scan(&item.ID, &item.Text) == nil {
			item.Text = strings.TrimPrefix(item.Text, "plain:")
			items = append(items, item)
		}
	}
	return items, rows.Err()
}

func (s *Server) createVectorTask(kind string, total int) (int64, error) {
	now := nowRFC3339()
	result, err := s.store.Exec(`INSERT INTO task_records
		(type, trigger, status, created_at, started_at, processed, total, unit, error_code, parameters, result, expires_at, artifact_expires_at)
		VALUES (?, 'manual', 'running', ?, ?, 0, ?, 'samples', '', '{}', '{}', ?, ?)`,
		vectorTaskType(kind), now, now, total, time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339Nano),
		time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func (s *Server) runVectorTask(taskID int64, kind string, items []vectorTaskSample) {
	texts := make([]string, len(items))
	for index, item := range items {
		texts[index] = item.Text
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.gateway.EmbeddingTimeout())
	defer cancel()
	vectors, err := s.gateway.Embed(ctx, texts)
	failures := make([]gin.H, 0)
	valid := 0
	if err == nil {
		for index, item := range items {
			raw, _ := json.Marshal(vectors[index])
			var updateErr error
			if kind == "content_compliance" {
				_, updateErr = s.store.Exec(`UPDATE content_semantic_samples SET vector_ciphertext = ?, vector_dim = ?,
					vector_status = 'ready', updated_at = ? WHERE id = ?`, string(raw), len(vectors[index]), nowRFC3339(), item.ID)
			} else {
				_, updateErr = s.store.Exec(`UPDATE smart_route_samples SET vector_ciphertext = ?, vector_dim = ?,
					updated_at = ? WHERE id = ?`, string(raw), len(vectors[index]), nowRFC3339(), item.ID)
			}
			if updateErr != nil {
				failures = append(failures, gin.H{"sampleID": item.ID, "errorMessage": updateErr.Error()})
			} else {
				valid++
			}
		}
	} else {
		for _, item := range items {
			failures = append(failures, gin.H{"sampleID": item.ID, "errorMessage": err.Error(), "errorCode": "vector_generation_failed"})
		}
		if kind == "content_compliance" {
			_, _ = s.store.Exec("UPDATE content_semantic_samples SET vector_status = 'failed', updated_at = ? WHERE vector_dim = 0", nowRFC3339())
		}
	}
	status, errorCode, errorMessage := "completed", "", ""
	if valid == 0 {
		status, errorCode, errorMessage = "failed", "vector_generation_failed", errMessage(err)
	} else if len(failures) > 0 {
		status = "failed"
		errorCode = "vector_partial_failure"
		errorMessage = fmt.Sprintf("%d of %d samples failed", len(failures), len(items))
	}
	if len(failures) > 100 {
		failures = failures[:100]
	}
	resultRaw, _ := json.Marshal(gin.H{"failures": failures, "omittedFailureDetails": maxInt(0, len(items)-valid-len(failures))})
	_, _ = s.store.Exec(`UPDATE task_records SET status = ?, finished_at = ?, processed = ?, error_code = ?, result = ? WHERE id = ?`,
		status, nowRFC3339(), len(items), errorCode, string(resultRaw), taskID)
	_ = errorMessage
}

func errMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func (s *Server) currentVectorTask(c *gin.Context, kind string) {
	current := s.latestRunningVectorTask(kind)
	if current == nil {
		c.Data(http.StatusOK, "application/json; charset=utf-8", []byte("null"))
		return
	}
	c.JSON(http.StatusOK, current)
}

func (s *Server) latestRunningVectorTask(kind string) gin.H {
	var id int64
	if s.store.QueryRow("SELECT id FROM task_records WHERE type = ? AND status IN ('pending','running') ORDER BY id DESC LIMIT 1", vectorTaskType(kind)).Scan(&id) != nil {
		return nil
	}
	view, _ := s.vectorTaskView(id, kind)
	return view
}

func (s *Server) vectorTaskItem(c *gin.Context, publicID string, kind string) {
	id, ok := parseTaskPublicID(publicID)
	if !ok {
		fail(c, http.StatusNotFound, "vector_task_not_found", "vector task not found")
		return
	}
	if strings.HasSuffix(c.FullPath(), "/cancel") {
		result, _ := s.store.Exec(`UPDATE task_records SET status = 'cancelled', cancel_requested_at = ?, finished_at = ?
			WHERE id = ? AND type = ? AND status IN ('pending','running')`, nowRFC3339(), nowRFC3339(), id, vectorTaskType(kind))
		affected, _ := result.RowsAffected()
		if affected == 0 {
			fail(c, http.StatusConflict, "vector_task_not_cancellable", "vector task is not running")
			return
		}
	}
	view, err := s.vectorTaskView(id, kind)
	if err != nil {
		fail(c, http.StatusNotFound, "vector_task_not_found", "vector task not found")
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) vectorTaskView(id int64, kind string) (gin.H, error) {
	var status, created, errorCode, result string
	var processed, total int64
	var finished sql.NullString
	err := s.store.QueryRow(`SELECT status, processed, COALESCE(total,0), error_code, result, created_at, finished_at
		FROM task_records WHERE id = ? AND type = ?`, id, vectorTaskType(kind)).Scan(&status, &processed, &total, &errorCode, &result, &created, &finished)
	if err != nil {
		return nil, err
	}
	failures := make([]gin.H, 0)
	omitted := 0
	if object := parseRawJSON(result); object != nil {
		if resultMap, ok := object.(map[string]any); ok {
			if raw, ok := resultMap["failures"].([]any); ok {
				for _, item := range raw {
					if failure, ok := item.(map[string]any); ok {
						failures = append(failures, failure)
					}
				}
			}
			omitted = intValue(resultMap["omittedFailureDetails"])
		}
	}
	completed := processed - int64(len(failures))
	if completed < 0 {
		completed = 0
	}
	errorMessage := ""
	if errorCode != "" {
		errorMessage = errorCode
	}
	return gin.H{
		"taskRecordId": id, "id": taskPublicID(id), "status": status, "total": total,
		"processed": processed, "completed": completed, "failed": len(failures),
		"currentSampleID": 0, "errorMessage": errorMessage, "errorCode": errorCode,
		"failures": failures, "omittedFailureDetails": omitted, "createdAt": created,
		"finishedAt": nullableString(finished),
	}, nil
}
