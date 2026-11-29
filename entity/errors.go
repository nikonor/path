package entity

import (
	"errors"
)

var (
	ErrObjectNotFound  = errors.New("object not found")
	ErrMessageNotFound = errors.New("message not found")
	ErrUserNotFound    = errors.New("user not found")
	ErrInvalidState    = errors.New("invalid auth state")
	ErrInvalidToken    = errors.New("invalid token")
	ErrAuthDisabled    = errors.New("auth is not configured")
	ErrAuthFailed      = errors.New("authorization failed")
)
