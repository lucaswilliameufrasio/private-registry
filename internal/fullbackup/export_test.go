package fullbackup

import "filippo.io/age"

// RecipientFingerprint exposes the bucket prefix derivation to tests outside
// the package, such as the integration journey that tampers with one object.
func RecipientFingerprint(recipient age.Recipient) (string, error) {
	return recipientFingerprint(recipient)
}
