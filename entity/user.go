package entity

import "time"

type User struct {
	Id          string
	Provider    string
	Subject     string
	CreatedAt   time.Time
	LastLoginAt time.Time
}
