package auth

import "testing"

func TestPasswordHashAndVerify(t *testing.T) {
	h := TestPasswordHasher()
	hash, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if hash == "correct horse battery staple" {
		t.Fatal("password was not hashed")
	}
	if !h.Verify("correct horse battery staple", hash) {
		t.Fatal("valid password rejected")
	}
	if h.Verify("wrong password", hash) {
		t.Fatal("invalid password accepted")
	}
	if h.Verify("anything", "$argon2id$broken") {
		t.Fatal("malformed hash accepted")
	}
}

func TestPasswordHashIsSalted(t *testing.T) {
	h := TestPasswordHasher()
	first, _ := h.Hash("same-password")
	second, _ := h.Hash("same-password")
	if first == second {
		t.Fatal("hashes should differ due to random salts")
	}
}

func TestNeedsRehash(t *testing.T) {
	cheap := TestPasswordHasher()
	strong := DefaultPasswordHasher()
	hash, _ := cheap.Hash("password")
	if !strong.NeedsRehash(hash) {
		t.Fatal("expected rehash for weaker parameters")
	}
	if cheap.NeedsRehash(hash) {
		t.Fatal("did not expect rehash for identical parameters")
	}
}
