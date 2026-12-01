package graphhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Error is a non-2xx response from Graph.
//
// Graph error bodies have the shape
// {"error":{"code":"...","message":"...","innerError":{"request-id":"..."}}}.
// Source: https://learn.microsoft.com/graph/errors
type Error struct {
	Status    int
	Code      string
	Message   string
	RequestID string
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("graph: HTTP %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.RequestID != "" {
		msg += " (request-id " + e.RequestID + ")"
	}
	return msg
}

type errorBody struct {
	Error struct {
		Code       string `json:"code"`
		Message    string `json:"message"`
		InnerError struct {
			RequestID string `json:"request-id"`
		} `json:"innerError"`
	} `json:"error"`
}

func newError(status int, h http.Header, body []byte) *Error {
	e := &Error{Status: status}
	var eb errorBody
	if json.Unmarshal(body, &eb) == nil {
		e.Code = eb.Error.Code
		e.Message = eb.Error.Message
		e.RequestID = eb.Error.InnerError.RequestID
	}
	if e.RequestID == "" && h != nil {
		e.RequestID = h.Get("request-id")
	}
	return e
}

// IsStatus reports whether err is a Graph *Error with one of the statuses.
func IsStatus(err error, statuses ...int) bool {
	var ge *Error
	if !errors.As(err, &ge) {
		return false
	}
	for _, s := range statuses {
		if ge.Status == s {
			return true
		}
	}
	return false
}
