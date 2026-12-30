package httpserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type contentImportRecord struct {
	Number      int    `json:"number"`
	Text        string `json:"text"`
	Remark      string `json:"remark"`
	Truncated   bool   `json:"truncated"`
	Outcome     string `json:"outcome,omitempty"`
	Word        string `json:"-"`
	Normalized  string `json:"-"`
	InvalidCode string `json:"-"`
	InvalidText string `json:"-"`
}

type contentImportIssue struct {
	Line    int    `json:"line"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type contentImportPreview struct {
	ContentSHA256       string                `json:"contentSHA256"`
	FileBytes           int64                 `json:"fileBytes"`
	Total               int64                 `json:"total"`
	EstimatedCreated    int64                 `json:"estimatedCreated"`
	EstimatedDuplicates int64                 `json:"estimatedDuplicates"`
	Invalid             int64                 `json:"invalid"`
	Examples            []string              `json:"examples"`
	Issues              []contentImportIssue  `json:"issues"`
	OmittedIssueCount   int64                 `json:"omittedIssueCount"`
	CanImport           bool                  `json:"canImport"`
	Records             []contentImportRecord `json:"records,omitempty"`
	records             []contentImportRecord
	policyGroupID       int64
	enabled             bool
	format              string
}

func (s *Server) contentImport(c *gin.Context, sample bool) {
	previewOnly := strings.HasSuffix(c.FullPath(), "/import-preview") || strings.HasSuffix(c.FullPath(), "/import-preview-url")
	urlMode := strings.HasSuffix(c.FullPath(), "/import-preview-url")
	content, policyGroupID, enabled, format, source, requestedHash, err := readImportRequest(c, urlMode)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_import_request", err.Error())
		return
	}
	if len(content) == 0 || len(content) > 100<<20 {
		fail(c, http.StatusBadRequest, "invalid_file_size", "file must contain 1 byte to 100 MiB")
		return
	}
	preview, err := s.buildImportPreview(c, sample, content, policyGroupID, enabled, format)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_import_content", err.Error())
		return
	}
	if urlMode {
		writeMultipartImportPreview(c, preview, content, sample, format)
		return
	}
	if previewOnly {
		c.JSON(http.StatusOK, preview)
		return
	}
	if requestedHash != "" && !strings.EqualFold(requestedHash, preview.ContentSHA256) {
		fail(c, http.StatusConflict, "content_changed", "uploaded content does not match the preview SHA-256")
		return
	}
	taskID, err := s.importContentRows(sample, preview, source)
	if err != nil {
		fail(c, http.StatusInternalServerError, "import_failed", err.Error())
		return
	}
	task, _ := s.taskView(taskID)
	c.JSON(http.StatusCreated, task)
}

func readImportRequest(c *gin.Context, urlMode bool) ([]byte, int64, bool, string, string, string, error) {
	if urlMode {
		var payload struct {
			URL           string `json:"url"`
			PolicyGroupID int64  `json:"policyGroupID"`
			Enabled       bool   `json:"enabled"`
			Format        string `json:"format"`
		}
		if err := json.NewDecoder(c.Request.Body).Decode(&payload); err != nil {
			return nil, 0, false, "", "", "", err
		}
		parsed, err := url.Parse(payload.URL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, 0, false, "", "", "", http.ErrNotSupported
		}
		request, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, parsed.String(), nil)
		client := &http.Client{Timeout: 30 * time.Second}
		response, err := client.Do(request)
		if err != nil {
			return nil, 0, false, "", "", "", err
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return nil, 0, false, "", "", "", io.ErrUnexpectedEOF
		}
		content, err := io.ReadAll(io.LimitReader(response.Body, (100<<20)+1))
		return content, payload.PolicyGroupID, payload.Enabled, payload.Format, "url", "", err
	}
	if err := c.Request.ParseMultipartForm(16 << 20); err != nil {
		return nil, 0, false, "", "", "", err
	}
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		return nil, 0, false, "", "", "", err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, (100<<20)+1))
	policyGroupID, _ := strconv.ParseInt(c.PostForm("policyGroupID"), 10, 64)
	enabled, _ := strconv.ParseBool(c.PostForm("enabled"))
	format := strings.ToLower(strings.TrimSpace(c.PostForm("format")))
	return content, policyGroupID, enabled, format, c.PostForm("source"), c.PostForm("contentSHA256"), err
}

func (s *Server) buildImportPreview(c *gin.Context, sample bool, content []byte, policyGroupID int64, enabled bool, format string) (*contentImportPreview, error) {
	if policyGroupID <= 0 {
		return nil, http.ErrNotSupported
	}
	if format == "" {
		format = "txt"
	}
	text := strings.TrimPrefix(string(content), "\ufeff")
	lines := parseImportLines(text, format)
	if len(lines) > 100000 {
		return nil, http.ErrBodyReadAfterClose
	}
	existing := map[string]bool{}
	if sample {
		rows, _ := s.store.Query("SELECT normalized_text_ciphertext FROM content_semantic_samples WHERE policy_group_id = ?", policyGroupID)
		if rows != nil {
			for rows.Next() {
				var raw string
				if rows.Scan(&raw) == nil {
					existing[strings.TrimPrefix(raw, "plain:")] = true
				}
			}
			_ = rows.Close()
		}
	} else {
		rows, _ := s.store.Query("SELECT normalized_word FROM content_sensitive_words WHERE policy_group_id = ?", policyGroupID)
		if rows != nil {
			for rows.Next() {
				var raw string
				if rows.Scan(&raw) == nil {
					existing[raw] = true
				}
			}
			_ = rows.Close()
		}
	}
	seen := map[string]bool{}
	records := make([]contentImportRecord, 0, len(lines))
	issues := make([]contentImportIssue, 0)
	examples := make([]string, 0, 20)
	var created, duplicates, invalid int64
	for index, line := range lines {
		record, normalized, code, message := classifyImportLine(sample, index+1, line)
		if code == "" {
			if existing[normalized] {
				code, message = "duplicate_existing", "value already exists in the policy group"
				record.Outcome = code
			} else if seen[normalized] {
				code, message = "duplicate_in_file", "duplicate value in file"
				record.Outcome = code
			} else {
				record.Outcome = "created"
			}
		} else {
			record.Outcome = code
		}
		records = append(records, record)
		switch {
		case code == "":
			created++
			seen[normalized] = true
			if len(examples) < 20 {
				value := record.Word
				if sample {
					value = record.Text
				}
				if runes := []rune(value); len(runes) > 255 {
					value = string(runes[:255])
				}
				examples = append(examples, value)
			}
		case strings.HasPrefix(code, "duplicate_"):
			duplicates++
			issues = append(issues, contentImportIssue{Line: index + 1, Code: code, Message: message})
		default:
			invalid++
			issues = append(issues, contentImportIssue{Line: index + 1, Code: code, Message: message})
		}
	}
	sort.SliceStable(issues, func(i, j int) bool { return issues[i].Line < issues[j].Line })
	omitted := int64(0)
	if len(issues) > 100 {
		omitted = int64(len(issues) - 100)
		issues = issues[:100]
	}
	digest := sha256.Sum256(content)
	preview := &contentImportPreview{
		ContentSHA256: hex.EncodeToString(digest[:]), FileBytes: int64(len(content)), Total: int64(len(lines)),
		EstimatedCreated: created, EstimatedDuplicates: duplicates, Invalid: invalid, Examples: examples,
		Issues: issues, OmittedIssueCount: omitted, CanImport: created > 0, records: records,
		policyGroupID: policyGroupID, enabled: enabled, format: format,
	}
	if sample {
		count := len(records)
		if count > 20 {
			count = 20
		}
		preview.Records = records[:count]
	}
	return preview, nil
}

func parseImportLines(text, format string) []string {
	if format == "csv" {
		reader := csv.NewReader(strings.NewReader(text))
		reader.FieldsPerRecord = -1
		rows, err := reader.ReadAll()
		if err == nil {
			lines := make([]string, 0, len(rows))
			for _, row := range rows {
				if len(row) == 0 {
					lines = append(lines, "")
				} else if len(row) > 1 {
					lines = append(lines, strings.Join(row, "\t"))
				} else {
					lines = append(lines, row[0])
				}
			}
			return lines
		}
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func classifyImportLine(sample bool, number int, line string) (contentImportRecord, string, string, string) {
	record := contentImportRecord{Number: number}
	value, remark := line, ""
	if sample {
		if index := strings.Index(line, "\t"); index >= 0 {
			value, remark = line[:index], line[index+1:]
		}
		value = strings.TrimSpace(value)
		record.Text, record.Remark = value, strings.TrimSpace(remark)
		record.Word = value
		if runes := []rune(value); len(runes) == 0 || len(runes) > 16384 {
			return record, "", "sample_text_invalid", "sample text must contain 1 to 16384 characters"
		}
		if len([]rune(record.Remark)) > 255 {
			return record, "", "sample_remark_invalid", "sample remark must contain at most 255 characters"
		}
		normalized := strings.ToLower(value)
		record.Normalized = normalized
		record.Truncated = false
		if len([]rune(record.Text)) > 120 {
			record.Truncated = true
			record.Text = string([]rune(record.Text)[:120])
		}
		return record, normalized, "", ""
	}
	value = strings.TrimSpace(line)
	record.Word, record.Text = value, value
	if value == "" {
		return record, "", "word_empty", "word is empty"
	}
	if len([]rune(value)) > 512 {
		return record, "", "word_too_long", "word exceeds 512 characters"
	}
	for _, char := range value {
		if char < 32 {
			return record, "", "word_control", "word contains a control character"
		}
	}
	normalized := strings.ToLower(value)
	record.Normalized = normalized
	return record, normalized, "", ""
}

func writeMultipartImportPreview(c *gin.Context, preview *contentImportPreview, content []byte, sample bool, format string) {
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	raw, _ := json.Marshal(preview)
	_ = writer.WriteField("preview", string(raw))
	filename := "words." + format
	if sample {
		filename = "samples." + format
	}
	part, _ := writer.CreateFormFile("file", filename)
	_, _ = part.Write(content)
	_ = writer.Close()
	c.Data(http.StatusOK, writer.FormDataContentType(), buffer.Bytes())
}

func (s *Server) importContentRows(sample bool, preview *contentImportPreview, source string) (int64, error) {
	now := nowRFC3339()
	taskType := "content_compliance_word_import"
	if sample {
		taskType = "content_compliance_sample_import"
	}
	result, err := s.store.Exec(`INSERT INTO task_records
		(type, trigger, status, created_at, started_at, finished_at, processed, total, unit, error_code, parameters, result,
		 expires_at, artifact_expires_at) VALUES (?, 'manual', 'completed', ?, ?, ?, ?, ?, 'rows', '', '{}', ?, ?, ?)`,
		taskType, now, now, now, preview.Total, preview.Total, "{}",
		time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339Nano), time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	taskID, _ := result.LastInsertId()
	var created int64
	for _, record := range preview.records {
		if record.Outcome != "created" {
			continue
		}
		if sample {
			insert, insertErr := s.store.Exec(`INSERT INTO content_semantic_samples
				(policy_group_id, text_ciphertext, normalized_text_ciphertext, vector_dim, vector_status, enabled, remark, created_at, updated_at)
				VALUES (?, ?, ?, 0, 'pending', ?, ?, ?, ?)`, preview.policyGroupID, "plain:"+record.Word,
				"plain:"+record.Normalized, boolInt(preview.enabled), record.Remark, now, now)
			if insertErr == nil {
				created++
			}
			_ = insert
		} else {
			insert, insertErr := s.store.Exec(`INSERT OR IGNORE INTO content_sensitive_words
				(policy_group_id, word, normalized_word, enabled, remark, created_at, updated_at)
				VALUES (?, ?, ?, ?, '', ?, ?)`, preview.policyGroupID, record.Word, record.Normalized,
				boolInt(preview.enabled), now, now)
			if insertErr == nil {
				if affected, _ := insert.RowsAffected(); affected > 0 {
					created++
				}
			}
		}
	}
	importResult := gin.H{
		"total": preview.Total, "created": created,
		"duplicates": preview.EstimatedDuplicates, "invalid": preview.Invalid,
		"issues": preview.Issues, "omittedIssueCount": preview.OmittedIssueCount,
	}
	raw, _ := json.Marshal(importResult)
	_, _ = s.store.Exec("UPDATE task_records SET processed = ?, result = ? WHERE id = ?", preview.Total, string(raw), taskID)
	_ = source
	return taskID, nil
}
