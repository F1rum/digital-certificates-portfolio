package auth

import (
	"context"

	"coursework/internal/sessions"
	"coursework/internal/users"
)

func ContextWithUser(
	ctx context.Context,
	user users.User,
	session sessions.Session,
) context.Context {
	return context.WithValue(ctx, authContextKey, AuthData{
		User:    user,
		Session: session,
	})
}
