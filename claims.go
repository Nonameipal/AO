package auth

import (
	"slices"

	"github.com/golang-jwt/jwt/v5"
)

const (
	RoleSuperAdmin = "super_admin"
	RoleBasic      = "basic"
)

type Claims struct {
	jwt.RegisteredClaims
	EmployeeID      int64  `json:"employeeId"`
	Login           string `json:"login"`
	FirstName       string `json:"firstName"`
	LastName        string `json:"lastName"`
	Email           string `json:"email"`
	DepartmentID    int64  `json:"departmentId"`
	SubDepartmentID *int64 `json:"subDepartmentId,omitempty"`
	PositionID      int64  `json:"positionId"`
	Role            string `json:"role"`
}

func (c *Claims) HasRole(roles ...string) bool {
	return slices.Contains(roles, c.Role)
}
