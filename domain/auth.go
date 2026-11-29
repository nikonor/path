package domain

const (
	ErrCodeInvalidState = 810
	ErrCodeInvalidToken = 811
	ErrCodeAuthFailed   = 812
	ErrCodeUserNotFound = 813
)

type Token struct {
	AccessToken string
	ExpiresIn   int
}

type User struct {
	Id string
}
