package auth

// Audit is the result of Ex Machina auditing its own token.
type Audit struct {
	Principal        string   `json:"principal"`
	TenantID         string   `json:"tenantId"`
	AppOnly          bool     `json:"appOnly"`
	GraphToken       bool     `json:"graphToken"`
	Permissions      []string `json:"permissions"`
	WritePermissions []string `json:"writePermissions"`
}

// HasWrite reports whether the token holds any permission that can write.
// When true, the analysis records finding EXM-R-008.
func (a Audit) HasWrite() bool { return len(a.WritePermissions) > 0 }

// SelfAudit decodes token and classifies its permissions.
func SelfAudit(token string) (Audit, error) {
	c, err := DecodeClaims(token)
	if err != nil {
		return Audit{}, err
	}
	return Audit{
		Principal:        c.Principal(),
		TenantID:         c.TenantID,
		AppOnly:          c.AppOnly(),
		GraphToken:       c.IsGraphToken(),
		Permissions:      c.Permissions(),
		WritePermissions: c.WritePermissions(),
	}, nil
}
