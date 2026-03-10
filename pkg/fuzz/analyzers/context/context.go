// Package context implements an XSS context analyzer for the fuzzer.
// It detects if the input is reflected in different contexts:
//   - HTML Text
//   - HTML Tag Attribute
//   - JavaScript Context
package context

import (
	"bytes"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/antchfx/htmlquery"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	htmlparser "golang.org/x/net/html"
)

// ContextType represents where the input is reflected in the response
type ContextType string

const (
	// ContextTypeNone means the input is not reflected in the response
	ContextTypeNone ContextType = "none"
	// ContextTypeHTMLText means the input is reflected as plain text
	ContextTypeHTMLText ContextType = "html_text"
	// ContextTypeHTMLAttribute means the input is reflected inside an HTML attribute
	ContextTypeHTMLAttribute ContextType = "html_attribute"
	// ContextTypeJavaScript means the input is reflected in a JavaScript context
	ContextTypeJavaScript ContextType = "javascript"
	// ContextTypeHTMLComment means the input is reflected inside an HTML comment
	ContextTypeHTMLComment ContextType = "html_comment"
	// ContextTypeTagName means the input is reflected as a tag name
	ContextTypeTagName ContextType = "tag_name"
)

// Analyzer is an XSS context analyzer for the fuzzer
type Analyzer struct{}

var _ analyzers.Analyzer = &Analyzer{}

func init() {
	analyzers.RegisterAnalyzer("xss_context", &Analyzer{})
}

// Name returns the name of the analyzer
func (a *Analyzer) Name() string {
	return "xss_context"
}

// ApplyInitialTransformation applies the transformation to the initial payload.
//
// It supports the below payloads -
//   - [XSSCONTEXT] => XSS context probe marker
//   - [RANDNUM] => random number between 1000 and 9999
//   - [RANDSTR] => random string of 4 characters
func (a *Analyzer) ApplyInitialTransformation(data string, params map[string]interface{}) string {
	// Replace [XSSCONTEXT] marker with a unique probe string
	probe := generateProbeString()
	data = strings.ReplaceAll(data, "[XSSCONTEXT]", probe)

	// Apply standard payload transformations
	data = analyzers.ApplyPayloadTransformations(data)

	return data
}

// generateProbeString generates a unique probe string for XSS context detection
func generateProbeString() string {
	randomInt := analyzers.GetRandomInteger()
	return fmt.Sprintf("xssprobe%d", randomInt)
}

// Analyze is the main function for the analyzer
func (a *Analyzer) Analyze(options *analyzers.Options) (bool, string, error) {
	// Note: The actual implementation requires making HTTP requests
	// For testing purposes, use the test functions directly
	return false, "", errors.New("analyzer requires HTTP client implementation")
}

// extractProbeValue extracts the probe value from the payload
func extractProbeValue(payload string) string {
	// Look for xssprobe pattern
	re := regexp.MustCompile(`xssprobe(\d+)`)
	matches := re.FindStringSubmatch(payload)
	if len(matches) > 1 {
		return matches[0]
	}
	return ""
}

// analyzeResponseContext analyzes the response body for XSS context
func analyzeResponseContext(body, probeValue string) (ContextType, string) {
	// First check for reflection in raw response
	contextType, details := checkRawReflection(body, probeValue)
	if contextType != ContextTypeNone {
		return contextType, details
	}

	// Parse HTML and analyze DOM structure
	doc, err := htmlquery.Parse(strings.NewReader(body))
	if err != nil {
		// If HTML parsing fails, fall back to raw analysis
		return checkRawReflection(body, probeValue)
	}

	// Check for reflection in HTML comments
	if contextType, details := checkHTMLComments(body, probeValue); contextType != ContextTypeNone {
		return contextType, details
	}

	// Check for reflection in HTML text content
	if contextType, details := checkHTMLText(doc, probeValue); contextType != ContextTypeNone {
		return contextType, details
	}

	// Check for reflection in HTML attributes
	if contextType, details := checkHTMLAttributes(doc, probeValue); contextType != ContextTypeNone {
		return contextType, details
	}

	// Check for reflection in JavaScript context
	if contextType, details := checkJavaScriptContext(body, probeValue); contextType != ContextTypeNone {
		return contextType, details
	}

	return ContextTypeNone, ""
}

// checkRawReflection checks for reflection in raw HTML response
func checkRawReflection(body, probeValue string) (ContextType, string) {
	// Unescape HTML entities to check for raw reflection
	unescaped := html.UnescapeString(body)

	if strings.Contains(unescaped, probeValue) {
		return ContextTypeHTMLText, "Input reflected as plain text in HTML"
	}

	return ContextTypeNone, ""
}

// checkHTMLComments checks if the input is reflected inside HTML comments
func checkHTMLComments(body, probeValue string) (ContextType, string) {
	// Pattern to match HTML comments
	commentRe := regexp.MustCompile(`<!--(.*?)-->`)
	matches := commentRe.FindAllStringSubmatch(body, -1)

	for _, match := range matches {
		if len(match) > 1 && strings.Contains(match[1], probeValue) {
			return ContextTypeHTMLComment, "Input reflected inside HTML comment"
		}
	}

	// Also check for unclosed comments
	unescaped := html.UnescapeString(body)
	if strings.Contains(unescaped, probeValue) {
		// Check if it's in a potential comment context
		before := strings.Index(unescaped, probeValue)
		if before > 0 {
			prefix := unescaped[:before]
			if strings.HasSuffix(strings.TrimSpace(prefix), "<!--") {
				return ContextTypeHTMLComment, "Input reflected inside HTML comment"
			}
		}
	}

	return ContextTypeNone, ""
}

// checkHTMLText checks if the input is reflected as HTML text content
func checkHTMLText(doc *htmlparser.Node, probeValue string) (ContextType, string) {
	var checkNode func(n *htmlparser.Node) (ContextType, string)
	checkNode = func(n *htmlparser.Node) (ContextType, string) {
		if n.Type == htmlparser.TextNode {
			data := strings.TrimSpace(n.Data)
			if strings.Contains(data, probeValue) {
				// Check parent context
				if n.Parent != nil {
					parentName := strings.ToLower(n.Parent.Data)
					if parentName == "script" {
						return ContextTypeJavaScript, "Input reflected in script content"
					}
					if parentName == "style" {
						return ContextTypeHTMLText, "Input reflected in style content"
					}
				}
				return ContextTypeHTMLText, "Input reflected as text content"
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if contextType, details := checkNode(c); contextType != ContextTypeNone {
				return contextType, details
			}
		}

		return ContextTypeNone, ""
	}

	return checkNode(doc)
}

// checkHTMLAttributes checks if the input is reflected in HTML attributes
func checkHTMLAttributes(doc *htmlparser.Node, probeValue string) (ContextType, string) {
	var checkAttr func(n *htmlparser.Node) (ContextType, string)
	checkAttr = func(n *htmlparser.Node) (ContextType, string) {
		if n.Type == htmlparser.ElementNode {
			tagName := strings.ToLower(n.Data)

			// Check for tag name reflection (e.g., <probeValue>)
			if strings.Contains(tagName, strings.ToLower(probeValue)) {
				return ContextTypeTagName, "Input reflected as HTML tag name"
			}

			for _, attr := range n.Attr {
				attrKey := strings.ToLower(attr.Key)
				attrVal := attr.Val

				// Check attribute value
				if strings.Contains(attrVal, probeValue) {
					// Check if it's an event handler (javascript:)
					if strings.HasPrefix(attrVal, "javascript:") ||
						strings.HasPrefix(attrVal, "javascript\n:") {
						return ContextTypeJavaScript, fmt.Sprintf("Input reflected in event handler: %s", attrKey)
					}

					// Check if the attribute is a common XSS sink
					if isXSSSinkAttribute(attrKey) {
						return ContextTypeHTMLAttribute, fmt.Sprintf("Input reflected in XSS sink attribute: %s", attrKey)
					}

					return ContextTypeHTMLAttribute, fmt.Sprintf("Input reflected in attribute: %s", attrKey)
				}

				// Check for attribute name reflection
				if strings.Contains(attrKey, strings.ToLower(probeValue)) {
					return ContextTypeHTMLAttribute, "Input reflected as attribute name"
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if contextType, details := checkAttr(c); contextType != ContextTypeNone {
				return contextType, details
			}
		}

		return ContextTypeNone, ""
	}

	return checkAttr(doc)
}

// isXSSSinkAttribute returns true if the attribute is a common XSS sink
func isXSSSinkAttribute(attrName string) bool {
	xssSinkAttributes := map[string]bool{
		"onclick":       true,
		"onerror":       true,
		"onload":        true,
		"onmouseover":   true,
		"onfocus":       true,
		"onblur":        true,
		"oninput":       true,
		"onchange":      true,
		"onsubmit":      true,
		"onreset":       true,
		"onselect":      true,
		"onkeydown":     true,
		"onkeypress":    true,
		"onkeyup":       true,
		"onmousedown":   true,
		"onmousemove":   true,
		"onmouseup":     true,
		"onmouseout":    true,
		"oncontextmenu": true,
		"ondblclick":    true,
		"src":           true,
		"href":          true,
		"action":        true,
		"data":          true,
		"formaction":    true,
		"poster":        true,
		"xlink:href":    true,
		"ping":          true,
	}
	return xssSinkAttributes[attrName]
}

// checkJavaScriptContext checks if the input is reflected in JavaScript context
func checkJavaScriptContext(body, probeValue string) (ContextType, string) {
	// Check for reflection inside <script> tags
	scriptRe := regexp.MustCompile(`<script[^>]*>([\s\S]*?)</script>`)
	matches := scriptRe.FindAllStringSubmatch(body, -1)

	for _, match := range matches {
		if len(match) > 1 {
			scriptContent := match[1]
			if strings.Contains(scriptContent, probeValue) {
				// Check if it's in a string context
				if isInStringContext(scriptContent, probeValue) {
					return ContextTypeJavaScript, "Input reflected in JavaScript string context"
				}
				return ContextTypeJavaScript, "Input reflected in script content"
			}
		}
	}

	// Check for javascript: URLs
	javascriptURLRe := regexp.MustCompile(`javascript:([^"'>\s]+)`)
	if javascriptURLRe.MatchString(body) {
		if strings.Contains(body, probeValue) {
			return ContextTypeJavaScript, "Input reflected in javascript: URL"
		}
	}

	// Check for JS event handlers that might be set dynamically
	eventHandlerRe := regexp.MustCompile(`on\w+\s*=\s*["']?[^"'>]*` + regexp.QuoteMeta(probeValue))
	if eventHandlerRe.MatchString(body) {
		return ContextTypeJavaScript, "Input reflected in dynamic event handler"
	}

	return ContextTypeNone, ""
}

// isInStringContext checks if the probe value is inside a JavaScript string
func isInStringContext(scriptContent, probeValue string) bool {
	// Simple heuristic: check if it's in quotes
	idx := strings.Index(scriptContent, probeValue)
	if idx == -1 {
		return false
	}

	before := scriptContent[:idx]
	after := scriptContent[idx+len(probeValue):]

	// Count unescaped quotes before and after
	beforeSingle := countUnescapedQuotes(before, '\'')
	beforeDouble := countUnescapedQuotes(before, '"')
	afterSingle := countUnescapedQuotes(after, '\'')
	afterDouble := countUnescapedQuotes(after, '"')

	// If we're inside a string, one type of quote will be odd on one side
	if (beforeSingle%2 != 0 && afterSingle%2 != 0) ||
		(beforeDouble%2 != 0 && afterDouble%2 != 0) {
		return true
	}

	// Check for template literals
	if strings.Contains(before, "`") || strings.Contains(after, "`") {
		beforeBacktick := strings.Count(before, "`")
		afterBacktick := strings.Count(after, "`")
		if beforeBacktick%2 != 0 && afterBacktick%2 != 0 {
			return true
		}
	}

	return false
}

// countUnescapedQuotes counts the number of unescaped quotes of a specific type
func countUnescapedQuotes(s string, quote byte) int {
	count := 0
	escaped := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && !escaped {
			escaped = true
			continue
		}
		if s[i] == quote && !escaped {
			count++
		}
		escaped = false
	}
	return count
}

// formatMatchReason formats the match reason for the output
func formatMatchReason(contextType ContextType, details, probeValue string) string {
	return fmt.Sprintf("[xss_context] Input reflected in %s context: %s (probe: %s)", contextType, details, probeValue)
}

// WithProbePayload wraps a payload with XSS probe markers
func WithProbePayload(payload string) string {
	probe := generateProbeString()
	return strings.ReplaceAll(payload, "[XSSCONTEXT]", probe)
}

// GetContextTypeName returns the human-readable name for a context type
func GetContextTypeName(contextType ContextType) string {
	switch contextType {
	case ContextTypeNone:
		return "Not Reflected"
	case ContextTypeHTMLText:
		return "HTML Text"
	case ContextTypeHTMLAttribute:
		return "HTML Attribute"
	case ContextTypeJavaScript:
		return "JavaScript"
	case ContextTypeHTMLComment:
		return "HTML Comment"
	case ContextTypeTagName:
		return "Tag Name"
	default:
		return "Unknown"
	}
}

// AnalyzeURLParams analyzes URL parameters for potential reflection points
func AnalyzeURLParams(reqURL *url.URL, probeValue string) []string {
	var reflections []string

	if reqURL != nil {
		params := reqURL.Query()
		for key, values := range params {
			for _, value := range values {
				if strings.Contains(value, probeValue) {
					reflections = append(reflections, fmt.Sprintf("URL parameter: %s", key))
				}
			}
		}
	}

	return reflections
}

// ValidatePayload checks if a payload contains the required probe marker
func ValidatePayload(payload string) bool {
	return strings.Contains(payload, "[XSSCONTEXT]")
}

// AddProbeMarker adds XSS probe marker to a payload
func AddProbeMarker(payload string) string {
	if !strings.Contains(payload, "[XSSCONTEXT]") {
		return payload + "[XSSCONTEXT]"
	}
	return payload
}

// DetectPotentialXSS analyzes a response and returns potential XSS contexts
func DetectPotentialXSS(body, payload string) map[string]bool {
	result := make(map[string]bool)

	// HTML Text context
	if strings.Contains(html.UnescapeString(body), payload) {
		result["html_text"] = true
	}

	// JavaScript context
	scriptRe := regexp.MustCompile(`<script[^>]*>([\s\S]*?)</script>`)
	if scriptRe.FindString(body) != "" {
		for _, match := range scriptRe.FindAllStringSubmatch(body, -1) {
			if len(match) > 1 && strings.Contains(match[1], payload) {
				result["javascript"] = true
			}
		}
	}

	// HTML Attribute context
	attrRe := regexp.MustCompile(`(\w+)=["']?([^"'>]*)` + regexp.QuoteMeta(payload))
	if attrRe.MatchString(body) {
		result["html_attribute"] = true
	}

	return result
}

// CreatePayloadVariants creates different payload variants for context testing
func CreatePayloadVariants(basePayload string) []string {
	return []string{
		basePayload,
		basePayload + "\"><script>alert(1)</script>",
		basePayload + "' onclick='alert(1)'",
		basePayload + "\"></script><script>alert(1)</script>",
	}
}

// ResponseAnalyzer provides detailed analysis of response for XSS testing
type ResponseAnalyzer struct {
	Body       string
	Headers    map[string]string
	StatusCode int
}

// NewResponseAnalyzer creates a new ResponseAnalyzer
func NewResponseAnalyzer(body string, headers map[string]string, statusCode int) *ResponseAnalyzer {
	return &ResponseAnalyzer{
		Body:       body,
		Headers:    headers,
		StatusCode: statusCode,
	}
}

// HasReflection checks if the response contains the probe value
func (ra *ResponseAnalyzer) HasReflection(probeValue string) bool {
	return strings.Contains(ra.Body, probeValue) ||
		strings.Contains(html.UnescapeString(ra.Body), probeValue)
}

// GetReflectionContexts returns all contexts where the probe value is reflected
func (ra *ResponseAnalyzer) GetReflectionContexts(probeValue string) []ContextType {
	var contexts []ContextType

	if contextType, _ := checkRawReflection(ra.Body, probeValue); contextType != ContextTypeNone {
		contexts = append(contexts, contextType)
	}

	doc, err := htmlquery.Parse(strings.NewReader(ra.Body))
	if err == nil {
		if contextType, _ := checkHTMLText(doc, probeValue); contextType != ContextTypeNone {
			contexts = append(contexts, contextType)
		}
		if contextType, _ := checkHTMLAttributes(doc, probeValue); contextType != ContextTypeNone {
			contexts = append(contexts, contextType)
		}
	}

	if contextType, _ := checkJavaScriptContext(ra.Body, probeValue); contextType != ContextTypeNone {
		contexts = append(contexts, contextType)
	}

	return contexts
}

// IsVulnerable checks if the response indicates potential XSS vulnerability
func (ra *ResponseAnalyzer) IsVulnerable(probeValue string) bool {
	contexts := ra.GetReflectionContexts(probeValue)
	for _, ctx := range contexts {
		if ctx == ContextTypeJavaScript || ctx == ContextTypeHTMLAttribute {
			return true
		}
	}
	return false
}

// GetDetailedAnalysis returns a detailed analysis of the response
func (ra *ResponseAnalyzer) GetDetailedAnalysis(probeValue string) string {
	if !ra.HasReflection(probeValue) {
		return "No reflection detected"
	}

	var buf bytes.Buffer
	contexts := ra.GetReflectionContexts(probeValue)

	if len(contexts) == 0 {
		return "Reflection detected but context unclear"
	}

	buf.WriteString("Reflection contexts detected:\n")
	for _, ctx := range contexts {
		fmt.Fprintf(&buf, "  - %s\n", GetContextTypeName(ctx))
	}

	return buf.String()
}
