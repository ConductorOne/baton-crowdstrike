package connector

import (
	"errors"
	"fmt"
	"strings"

	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"google.golang.org/grpc/codes"
)

// crowdStrikeErrorBody decodes the errors envelope of a CrowdStrike REST
// response for uhttp.WithErrorResponse.
type crowdStrikeErrorBody struct {
	Errors []*models.MsaAPIError `json:"errors"`
}

func (e *crowdStrikeErrorBody) Message() string {
	msgs := make([]string, 0, len(e.Errors))
	for _, apiErr := range e.Errors {
		if apiErr != nil && apiErr.Message != nil {
			msgs = append(msgs, *apiErr.Message)
		}
	}

	return strings.Join(msgs, "; ")
}

// namesID reports whether one of the errors is about the given entity id.
func (e *crowdStrikeErrorBody) namesID(id string) bool {
	for _, apiErr := range e.Errors {
		if apiErr != nil && apiErr.ID == id {
			return true
		}
	}

	return false
}

// wrapCrowdStrikeError maps CrowdStrike gofalcon errors into Baton-friendly
// gRPC codes, falling back to message inspection when the SDK hides status data.
func wrapCrowdStrikeError(err error, operation string) error {
	if err == nil {
		return nil
	}

	// Try to extract CrowdStrike-specific error information from structured response
	code, message := extractCrowdStrikeError(err)
	if code != 0 {
		grpcCode := httpStatusToGRPCCode(code)
		return uhttp.WrapErrors(
			grpcCode,
			fmt.Sprintf("%s: %s", operation, message),
			err,
		)
	}

	// Fallback: Inspect error message for common HTTP status code patterns
	// This is necessary because gofalcon SDK doesn't always expose structured errors
	errMsg := strings.ToLower(err.Error())

	// Authentication errors
	if strings.Contains(errMsg, "401") || strings.Contains(errMsg, "unauthorized") {
		return uhttp.WrapErrors(codes.Unauthenticated, fmt.Sprintf("%s: authentication failed", operation), err)
	}

	// Permission errors
	if strings.Contains(errMsg, "403") || strings.Contains(errMsg, "forbidden") {
		return uhttp.WrapErrors(codes.PermissionDenied, fmt.Sprintf("%s: permission denied", operation), err)
	}

	// Not Found errors
	if strings.Contains(errMsg, "404") || strings.Contains(errMsg, "not found") {
		return uhttp.WrapErrors(codes.NotFound, fmt.Sprintf("%s: resource not found", operation), err)
	}

	// Rate limiting errors
	if strings.Contains(errMsg, "429") || strings.Contains(errMsg, "too many requests") || strings.Contains(errMsg, "rate limit") {
		return uhttp.WrapErrors(codes.ResourceExhausted, fmt.Sprintf("%s: rate limit exceeded", operation), err)
	}

	// Server errors (5xx)
	if strings.Contains(errMsg, "500") || strings.Contains(errMsg, "503") ||
		strings.Contains(errMsg, "internal server error") || strings.Contains(errMsg, "service unavailable") {
		return uhttp.WrapErrors(codes.Unavailable, fmt.Sprintf("%s: service unavailable", operation), err)
	}

	// Timeout errors
	if strings.Contains(errMsg, "timeout") || strings.Contains(errMsg, "deadline exceeded") {
		return uhttp.WrapErrors(codes.DeadlineExceeded, fmt.Sprintf("%s: request timeout", operation), err)
	}

	// Network/connection errors
	if strings.Contains(errMsg, "connection") || strings.Contains(errMsg, "network") {
		return uhttp.WrapErrors(codes.Unavailable, fmt.Sprintf("%s: network error", operation), err)
	}

	// Default: treat as unknown to avoid unintended retries
	// Unknown is safer than Unavailable because Unavailable triggers automatic retries
	return uhttp.WrapErrors(codes.Unknown, fmt.Sprintf("%s: unknown error", operation), err)
}

// extractCrowdStrikeError extracts the first structured CrowdStrike API error
// when the gofalcon response exposes its errors payload.
func extractCrowdStrikeError(err error) (int, string) {
	if err == nil {
		return 0, ""
	}

	type csError interface {
		GetErrors() []models.MsaAPIError
	}

	var csErr csError
	if errors.As(err, &csErr) {
		errs := csErr.GetErrors()
		if len(errs) > 0 {
			firstErr := errs[0]
			if firstErr.Code != nil && firstErr.Message != nil {
				code := int(*firstErr.Code)
				message := *firstErr.Message
				return code, message
			}
		}
	}

	return 0, ""
}

// isConflictError reports whether CrowdStrike returned a 409 Conflict, including
// untyped 409 errors from gofalcon's generic response path.
func isConflictError(err error) bool {
	if err == nil {
		return false
	}

	code, _ := extractCrowdStrikeError(err)
	if code == 409 {
		return true
	}

	errMsg := strings.ToLower(err.Error())
	return strings.Contains(errMsg, "409") || strings.Contains(errMsg, "conflict")
}

// isNotFoundError reports whether CrowdStrike returned 404 Not Found so delete
// operations can treat already-deleted users as success.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}

	code, _ := extractCrowdStrikeError(err)
	if code == 404 {
		return true
	}

	errMsg := strings.ToLower(err.Error())
	return strings.Contains(errMsg, "404") || strings.Contains(errMsg, "not found")
}

// httpStatusToGRPCCode maps HTTP status codes to gRPC codes.
func httpStatusToGRPCCode(statusCode int) codes.Code {
	switch statusCode {
	case 400:
		return codes.InvalidArgument
	case 401:
		return codes.Unauthenticated
	case 403:
		return codes.PermissionDenied
	case 404:
		return codes.NotFound
	case 408:
		return codes.DeadlineExceeded
	case 409:
		return codes.AlreadyExists
	case 429:
		return codes.ResourceExhausted
	case 500, 502, 503:
		return codes.Unavailable
	case 501:
		return codes.Unimplemented
	case 504:
		return codes.DeadlineExceeded
	default:
		if statusCode >= 500 {
			return codes.Unavailable
		}
		if statusCode >= 400 {
			return codes.InvalidArgument
		}
		return codes.Unknown
	}
}
