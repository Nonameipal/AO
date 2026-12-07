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
	EmployeeID      int64               `json:"employeeId"`
	Login           string              `json:"login"`
	FirstName       string              `json:"firstName"`
	LastName        string              `json:"lastName"`
	Email           string              `json:"email"`
	DepartmentID    int64               `json:"departmentId"`
	SubDepartmentID *int64              `json:"subDepartmentId,omitempty"`
	PositionID      int64               `json:"positionId"`
	Role            string              `json:"role"`
	Roles           map[string][]string `json:"roles,omitempty"`
}

func (c *Claims) HasRole(roles ...string) bool {
	return slices.Contains(roles, c.Role)
}

func (c *Claims) ServiceRoles(service string) []string {
	return c.Roles[service]
}

func (c *Claims) HasServiceRole(service string, roles ...string) bool {
	for _, role := range c.Roles[service] {
		if slices.Contains(roles, role) {
			return true
		}
	}
	return false
}
