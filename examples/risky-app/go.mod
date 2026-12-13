module github.com/acme/svc

go 1.22

require (
	github.com/gin-gonic/gin v1.10.0
	golang.org/x/crypto v0.24.0 // indirect
)

replace github.com/acme/auth => ../auth-fork
