package grant

const testGoauthyIssuer = "https://id.ied.example.test"

func ptr(value string) *string { return &value }

func validateTestCapability(c HttpCapability) error {
	digest, e := HttpCapabilityContractDigest(c)
	if e != nil {
		return e
	}
	c.ContractDigest = digest
	return validateCapability(c)
}
